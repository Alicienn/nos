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
//! - des méthodes ajoutées à [`NodeSchema`] et à [`YangContext`] pour retrouver les instances
//!   d'extension d'un schéma, dont `ncs:servicepoint` ([`NodeSchema::service_point`]) ;
//! - les constantes [`MODULE_TAILF_NCS`] et [`EXTENSION_SERVICEPOINT`].
//!
//! # Ce que M1 fait et ne fait pas
//!
//! M1 **lit** les extensions et vérifie leur forme à `compile()` (extension définie, argument
//! présent ou absent selon la définition : [`YangError::InvalidExtension`](crate::erreurs::ErreurYang::ExtensionInvalide)). Il n'interprète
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
//! # fn exemple(ctx: &nos_yang::context::YangContext) {
//! for (point, node) in ctx.service_points() {
//!     println!("{point} -> {}", node.schema_path());
//! }
//! let memes = ctx.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
//! assert!(memes.len() >= ctx.service_points().len());
//! # }
//! ```

use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use crate::context::YangContext;
use crate::errors::{YangError, ExtensionReason};
use crate::schema::{NodeKind, NodeSchema};

/// Nom du module qui définit `servicepoint` (le **nom du module**, pas son préfixe `ncs`).
pub const MODULE_TAILF_NCS: &str = "tailf-ncs";

/// Nom local de l'extension qui désigne un point de service.
pub const EXTENSION_SERVICEPOINT: &str = "servicepoint";

/// Une extension déclarée par un module (`extension name { argument arg; }`).
///
/// ```
/// use nos_yang::extensions::DefinitionExtension;
///
/// let d = DefinitionExtension::new_value("tailf-ncs", "servicepoint", Some("name"));
/// assert_eq!(d.module(), "tailf-ncs");
/// assert_eq!(d.name(), "servicepoint");
/// assert_eq!(d.argument(), Some("name"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionExtension {
    /// Module qui déclare l'extension.
    module: String,
    /// Nom local de l'extension.
    name: String,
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
    /// let d = DefinitionExtension::new_value("ex", "marque", None);
    /// assert_eq!(d.argument(), None);
    /// ```
    pub fn new_value(module: &str, name: &str, argument: Option<&str>) -> DefinitionExtension {
        DefinitionExtension {
            module: module.to_owned(),
            name: name.to_owned(),
            argument: argument.map(str::to_owned),
        }
    }

    /// Nom du module qui déclare l'extension (pour une extension déclarée dans un sous-module :
    /// le module auquel il appartient).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::new_value("m", "e", None).module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Nom local de l'extension (sans préfixe).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::new_value("m", "e", None).name(), "e");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Nom de l'argument déclaré par `argument`, `None` si l'extension n'en a pas.
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::new_value("m", "e", Some("a")).argument(), Some("a"));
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
/// let u = UsageExtension::new_value(
///     "tailf-ncs",
///     "servicepoint",
///     "http://tail-f.com/ns/ncs",
///     Some("l3vpn"),
///     Vec::new(),
///     Vec::new(),
/// );
/// assert_eq!(u.module(), "tailf-ncs");
/// assert_eq!(u.argument(), Some("l3vpn"));
/// assert!(u.sub_instructions().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageExtension {
    /// Module qui définit l'extension.
    module: String,
    /// Nom local de l'extension.
    name: String,
    /// Espace de noms du module qui définit l'extension.
    namespace: String,
    /// Argument de l'instance, `None` si l'instance n'en a pas.
    argument: Option<String>,
    /// Sous-instructions qui sont elles-mêmes des instances d'extension, dans l'ordre du texte.
    sub_instructions: Vec<UsageExtension>,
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
    /// let u = UsageExtension::new_value("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.name(), "e");
    /// ```
    pub fn new_value(
        module: &str,
        name: &str,
        namespace: &str,
        argument: Option<&str>,
        sub_instructions: Vec<UsageExtension>,
        instructions_yang: Vec<(String, Option<String>)>,
    ) -> UsageExtension {
        UsageExtension {
            module: module.to_owned(),
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            argument: argument.map(str::to_owned),
            sub_instructions,
            instructions_yang,
        }
    }

    /// Nom du module qui **définit** l'extension (jamais le préfixe écrit dans le texte).
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::new_value("m", "e", "urn:m", None, Vec::new(), Vec::new());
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
    /// let u = UsageExtension::new_value("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.name(), "e");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Espace de noms du module qui définit l'extension.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::new_value("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert_eq!(u.namespace(), "urn:m");
    /// ```
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Argument de l'instance : `None` si l'extension n'a pas d'argument, `Some("")` pour un
    /// argument vide écrit `""`.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::new_value("m", "e", "urn:m", Some(""), Vec::new(), Vec::new());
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
    /// let u = UsageExtension::new_value("m", "e", "urn:m", None, Vec::new(), Vec::new());
    /// assert!(u.sub_instructions().is_empty());
    /// ```
    pub fn sub_instructions(&self) -> &[UsageExtension] {
        &self.sub_instructions
    }

    /// Les sous-instructions YANG ordinaires (mot-clé, argument), dans l'ordre du texte. Seul le
    /// premier niveau est rendu : les enfants de ces instructions ne le sont pas.
    ///
    /// ```
    /// use nos_yang::extensions::UsageExtension;
    ///
    /// let u = UsageExtension::new_value(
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

impl<'c> NodeSchema<'c> {
    /// Toutes les instances d'extension portées par le nœud, après expansion de `uses` et
    /// d'`augment`. Jamais d'erreur : liste vide si le nœud n'en porte aucune.
    ///
    /// Ordre : d'abord les instances écrites sur le nœud lui-même (ordre du texte), puis celles
    /// venues d'un `uses` (écrites sous `uses` ou sous un `refine`), puis celles venues d'un
    /// `augment` qui cible le nœud (dans l'ordre de [`YangContext::modules`]). Voir la section 2
    /// de la proposition WP301.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// for e in n.extensions() {
    ///     println!("{}:{} = {:?}", e.module(), e.name(), e.argument());
    /// }
    /// # }
    /// ```
    pub fn extensions(&self) -> Vec<UsageExtension> {
        self.extensions_data().to_vec()
    }

    /// La première instance de [`NodeSchema::extensions`] dont le module qui définit l'extension
    /// est `module` et dont le nom local est `name`. `None` si aucune.
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// let e = n.extension("tailf-ncs", "servicepoint");
    /// assert!(e.is_none() || e.is_some_and(|u| u.argument().is_some()));
    /// # }
    /// ```
    pub fn extension(&self, module: &str, name: &str) -> Option<UsageExtension> {
        self.extensions_data()
            .iter()
            .find(|u| u.module == module && u.name == name)
            .cloned()
    }

    /// L'argument de `ncs:servicepoint` (module `tailf-ncs`, extension `servicepoint`) quand le
    /// nœud est une `list` ou un `container` qui la porte ; `None` sinon (autre genre de nœud,
    /// extension absente, argument absent). Si le nœud porte plusieurs `servicepoint`, c'est la
    /// première de [`NodeSchema::extensions`].
    ///
    /// ```no_run
    /// # fn exemple(n: nos_yang::schema::NodeSchema<'_>) {
    /// if let Some(point) = n.service_point() {
    ///     println!("point de service : {point}");
    /// }
    /// # }
    /// ```
    pub fn service_point(&self) -> Option<String> {
        if !matches!(
            self.kind(),
            NodeKind::List | NodeKind::Container { .. }
        ) {
            return None;
        }
        self.extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .and_then(|u| u.argument().map(str::to_owned))
    }
}

impl YangContext {
    /// Tous les nœuds du schéma qui portent l'extension (`module` = module qui la définit, `name` =
    /// nom local), **dans l'ordre croissant de [`SchemaNodeId::rank`](crate::contexte::IdNoeudSchema::rang)**
    /// (ordre du document, déterministe). Vide si aucun nœud ne la porte, ou si le module est
    /// inconnu (jamais d'erreur).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let nodes = ctx.nodes_with_extension("tailf-ncs", "servicepoint");
    /// assert!(nodes.windows(2).all(|p| p[0].id().rank() < p[1].id().rank()));
    /// # }
    /// ```
    pub fn nodes_with_extension(&self, module: &str, name: &str) -> Vec<NodeSchema<'_>> {
        self.schema()
            .nodes_with_extension(module, name)
            .iter()
            .map(|&i| NodeSchema::new(self, i))
            .collect()
    }

    /// Les points de service du schéma : couples (argument de `ncs:servicepoint`, nœud), dans
    /// l'ordre de [`YangContext::nodes_with_extension`]. Deux nœuds qui portent le même point
    /// sont tous deux rendus (ce n'est pas une erreur de M1).
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// let names: Vec<String> = ctx.service_points().into_iter().map(|(p, _)| p).collect();
    /// println!("{noms:?}");
    /// # }
    /// ```
    pub fn service_points(&self) -> Vec<(String, NodeSchema<'_>)> {
        self.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .into_iter()
            .filter_map(|n| n.service_point().map(|p| (p, n)))
            .collect()
    }

    /// Les extensions déclarées par un module (`extension` de son texte, puis de ses
    /// sous-modules dans l'ordre des `include`), dans l'ordre du texte. Vide si le module n'existe
    /// pas (jamais d'erreur). Le module est choisi comme par [`YangContext::module`].
    ///
    /// ```no_run
    /// # fn exemple(ctx: &nos_yang::context::YangContext) {
    /// for d in ctx.definitions_extensions("tailf-ncs") {
    ///     println!("{} (argument : {:?})", d.name(), d.argument());
    /// }
    /// # }
    /// ```
    pub fn definitions_extensions(&self, module: &str) -> Vec<DefinitionExtension> {
        match self.module_ref(module) {
            Some(info) => self
                .schema()
                .definitions(&info.name, info.revision.as_deref())
                .to_vec(),
            None => Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Copie de l'arbre parsé (remplie par `binding.rs`) et calcul des instances de chaque nœud
// ---------------------------------------------------------------------------------------------
//
// Cette partie est du code sûr : `binding.rs` copie, pendant `compile()`, ce qu'il lit dans
// l'arbre parsé de libyang (instances d'extension, `uses`, `refine`, `augment`, groupements,
// `import`, définitions d'`extension`), puis tout le calcul se fait ici, sur des données Rust.
// Les clés `usize` ne sont que des identités de structures libyang, jamais déréférencées.

/// Une instruction copiée : instance d'extension, ou sous-instruction (générique) d'une instance.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawInstruction {
    /// Mot-clé tel qu'écrit (`préfixed:name` pour une instance d'extension).
    pub word: String,
    /// Argument, `None` s'il n'y en a pas.
    pub argument: Option<String>,
    /// Clé du module (ou sous-module) dans le texte duquel l'instruction est écrite.
    pub module: usize,
    /// Sous-instructions, dans l'ordre du texte.
    pub children: Vec<RawInstruction>,
}

/// Les énoncés de l'arbre parsé dont le calcul a besoin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawKind {
    /// `grouping`.
    Grouping,
    /// `uses`.
    Uses,
    /// `augment`.
    Augment,
    /// Tout autre énoncé (conteneur, liste, `choice`, entrée, sortie...).
    Other,
}

/// Un énoncé de l'arbre parsé : nom, parent, instances d'extension qu'il porte.
#[derive(Debug, Clone)]
pub(crate) struct RawNode {
    /// Genre.
    pub kind: RawKind,
    /// Nom ; pour un `uses`, le nom du groupement ; pour un `augment`, la cible.
    pub name: String,
    /// Énoncé parent (clé), `None` au premier niveau d'un module.
    pub parent: Option<usize>,
    /// Clé du module (ou sous-module) où l'énoncé est écrit.
    pub module: usize,
    /// Groupements déclarés directement sous l'énoncé.
    pub groupings: Vec<usize>,
    /// Instances d'extension écrites sur l'énoncé.
    pub exts: Vec<RawInstruction>,
    /// Pour un `uses` : `(target, instances)` de chaque `refine`.
    pub refines: Vec<(String, Vec<RawInstruction>)>,
}

/// Un module ou un sous-module parsé.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawModule {
    /// Nom du module ou du sous-module.
    pub name: String,
    /// Préfixe propre (pour un sous-module : celui de `belongs-to`).
    pub path_prefix: String,
    /// Espace de noms du module (celui du module principal pour un sous-module).
    pub namespace: String,
    /// Clé du module principal (la sienne pour un module).
    pub principal: usize,
    /// `(préfixed, clusteré du module principal importé)`.
    pub imports: Vec<(String, usize)>,
    /// Sous-modules inclus (clés), dans l'ordre des `include`.
    pub included: Vec<usize>,
    /// `(name, name de l'argument)` de chaque `extension` déclarée, dans l'ordre du texte.
    pub extensions: Vec<(String, Option<String>)>,
    /// Groupements de premier niveau.
    pub groupings: Vec<usize>,
}

/// Arbre parsé copié : tous les modules chargés et leurs énoncés.
#[derive(Debug, Default)]
pub(crate) struct RawTree {
    modules: HashMap<usize, RawModule>,
    nodes: HashMap<usize, RawNode>,
    /// Énoncés `augment`, dans l'ordre de copie.
    augments: Vec<usize>,
    /// Énoncés `uses`, dans l'ordre de copie.
    uses: Vec<usize>,
    /// Groupement (clé) vers les `uses` qui le désignent.
    uses_by_target: HashMap<usize, Vec<usize>>,
}

/// Un nœud de la chaîne compilée, de la racine au nœud courant.
#[derive(Debug, Clone)]
pub(crate) struct CompiledFrame {
    /// Clé de l'énoncé parsé du nœud compilé (0 : aucun).
    pub key: usize,
    /// Nom du nœud compilé.
    pub name: String,
    /// Nœud implicite (`case` abrégé) : invisible dans une cible de `refine`.
    pub implicit: bool,
}

/// Une instance venue d'un `augment`, vue côté schéma compilé.
#[derive(Debug, Clone)]
pub(crate) struct CompiledExtension {
    /// Module dans le texte duquel l'`augment` est écrit.
    pub module_write: String,
    /// Module qui définit l'extension.
    pub module: String,
    /// Nom local de l'extension.
    pub name: String,
    /// Espace de noms du module qui définit l'extension.
    pub namespace: String,
    /// Argument.
    pub argument: Option<String>,
}

/// Profondeur maximale suivie dans les chaînes de `uses` et les instances imbriquées.
const EXT_DEPTH: usize = 64;

/// Dernier pas d'un identifiant de nœud de schéma, sans préfixe : `/a:b/c:d` donne `d`.
fn last_step(target: &str) -> &str {
    let step = target.rsplit('/').next().unwrap_or(target);
    step.rsplit(':').next().unwrap_or(step)
}

impl RawTree {
    /// Ajoute un module ou un sous-module.
    pub(crate) fn add_module(&mut self, key: usize, module: RawModule) {
        self.modules.insert(key, module);
    }

    /// Ajoute un énoncé.
    pub(crate) fn add_node(&mut self, key: usize, node: RawNode) {
        match node.kind {
            RawKind::Augment => self.augments.push(key),
            RawKind::Uses => self.uses.push(key),
            RawKind::Grouping | RawKind::Other => {}
        }
        self.nodes.insert(key, node);
    }

    /// Termine la copie : relie chaque `uses` à son groupement.
    pub(crate) fn finish(&mut self) {
        let mut links: Vec<(usize, usize)> = Vec::new();
        for &u in &self.uses {
            if let Some(g) = self.grouping_of(u) {
                links.push((g, u));
            }
        }
        for (g, u) in links {
            self.uses_by_target.entry(g).or_default().push(u);
        }
    }

    /// Le module principal et ses sous-modules (en profondeur, dans l'ordre des `include`).
    fn family(&self, key: usize) -> Vec<usize> {
        let Some(m) = self.modules.get(&key) else {
            return Vec::new();
        };
        let mut stack = vec![m.principal];
        let mut seen_items: Vec<usize> = Vec::new();
        while let Some(k) = stack.pop() {
            if seen_items.contains(&k) || seen_items.len() > 4096 {
                continue;
            }
            seen_items.push(k);
            if let Some(mk) = self.modules.get(&k) {
                for &i in mk.included.iter().rev() {
                    stack.push(i);
                }
            }
        }
        seen_items
    }

    /// Le groupement que désigne le `uses` `u`.
    fn grouping_of(&self, u: usize) -> Option<usize> {
        let bare = self.nodes.get(&u)?;
        let m = self.modules.get(&bare.module)?;
        let (autre_module, local) = match bare.name.split_once(':') {
            Some((p, l)) if p != m.path_prefix => {
                let target = m.imports.iter().find(|(x, _)| x == p)?.1;
                (Some(target), l)
            }
            Some((_, l)) => (None, l),
            None => (None, bare.name.as_str()),
        };
        let find = |list: &[usize]| {
            list
                .iter()
                .copied()
                .find(|g| self.nodes.get(g).is_some_and(|n| n.name == local))
        };
        let first_level = |key: usize| {
            self.family(key)
                .iter()
                .find_map(|k| self.modules.get(k).and_then(|m| find(&m.groupings)))
        };
        if let Some(target) = autre_module {
            return first_level(target);
        }
        let mut current = bare.parent;
        let mut guard = 0;
        while let Some(x) = current {
            guard += 1;
            if guard > 4096 {
                break;
            }
            let nx = self.nodes.get(&x)?;
            if let Some(g) = find(&nx.groupings) {
                return Some(g);
            }
            current = nx.parent;
        }
        first_level(bare.module)
    }

    fn is_grouping(&self, key: usize) -> bool {
        self.nodes
            .get(&key)
            .is_some_and(|n| n.kind == RawKind::Grouping)
    }

    /// Résout `préfixed:name` écrit dans le module `module` : clé du module principal qui définit,
    /// et nom local. `None` si le préfixe ne mène à rien.
    fn resolve(&self, module: usize, written: &str) -> Option<(usize, String)> {
        let (p, l) = written.split_once(':')?;
        let m = self.modules.get(&module)?;
        let target = if p == m.path_prefix {
            m.principal
        } else {
            m.imports.iter().find(|(x, _)| x == p)?.1
        };
        Some((target, l.to_owned()))
    }

    /// Une instance copiée, résolue : module qui définit, nom local, espace de noms, argument et
    /// sous-instructions. `None` si l'extension n'est pas définie (ce qui n'arrive pas pour un
    /// module que libyang a accepté).
    fn usage(&self, e: &RawInstruction, depth: usize) -> Option<UsageExtension> {
        if depth > EXT_DEPTH {
            return None;
        }
        let (target, local) = self.resolve(e.module, &e.word)?;
        let defined = self.family(target).iter().any(|k| {
            self.modules
                .get(k)
                .is_some_and(|m| m.extensions.iter().any(|(n, _)| *n == local))
        });
        if !defined {
            return None;
        }
        let principal = self.modules.get(&self.modules.get(&target)?.principal)?;
        let mut sub = Vec::new();
        let mut yang = Vec::new();
        for c in &e.children {
            if c.word.contains(':') {
                if let Some(u) = self.usage(c, depth + 1) {
                    sub.push(u);
                }
            } else {
                yang.push((c.word.clone(), c.argument.clone()));
            }
        }
        Some(UsageExtension {
            module: principal.name.clone(),
            name: local,
            namespace: principal.namespace.clone(),
            argument: e.argument.clone(),
            sub_instructions: sub,
            instructions_yang: yang,
        })
    }

    /// Les `extension` déclarées par le module de clé `key` puis par ses sous-modules.
    pub(crate) fn definitions(&self, key: usize) -> Vec<DefinitionExtension> {
        let Some(principal) = self
            .modules
            .get(&key)
            .and_then(|m| self.modules.get(&m.principal))
        else {
            return Vec::new();
        };
        let mut output = Vec::new();
        for k in self.family(key) {
            if let Some(m) = self.modules.get(&k) {
                for (name, argument) in &m.extensions {
                    output.push(DefinitionExtension::new_value(
                        &principal.name,
                        name,
                        argument.as_deref(),
                    ));
                }
            }
        }
        output
    }

    /// La chaîne de `uses` qui a ajouté, au niveau `site`, un nœud de premier niveau du groupement
    /// `g`, du plus proche au plus éloigné. `None` si aucun `uses` n'est retrouvé.
    fn chain_uses(
        &self,
        g: usize,
        site: Option<&CompiledFrame>,
        module_node: &str,
        depth: usize,
    ) -> Option<Vec<usize>> {
        if depth > EXT_DEPTH {
            return None;
        }
        for &u in self.uses_by_target.get(&g)? {
            let bare = self.nodes.get(&u)?;
            match bare.parent {
                Some(pp) if self.is_grouping(pp) => {
                    if let Some(remains) = self.chain_uses(pp, site, module_node, depth + 1) {
                        let mut v = vec![u];
                        v.extend(remains);
                        return Some(v);
                    }
                }
                _ => {
                    if self.site_matches(u, site, module_node) {
                        return Some(vec![u]);
                    }
                }
            }
        }
        None
    }

    /// Le `uses` `u` est-il écrit à l'endroit `site` (nœud compilé parent, `None` : premier niveau
    /// d'un module) ?
    fn site_matches(&self, u: usize, site: Option<&CompiledFrame>, module_node: &str) -> bool {
        let Some(bare) = self.nodes.get(&u) else {
            return false;
        };
        let module_name = |key: usize| {
            self.modules
                .get(&key)
                .and_then(|m| self.modules.get(&m.principal))
                .map(|p| p.name.as_str())
        };
        match (bare.parent, site) {
            (Some(p), Some(s)) => {
                p == s.key
                    || self.nodes.get(&p).is_some_and(|a| {
                        a.kind == RawKind::Augment
                            && last_step(&a.name) == s.name
                            && module_name(a.module) == Some(module_node)
                    })
            }
            (None, None) => module_name(bare.module) == Some(module_node),
            _ => false,
        }
    }

    /// Les instances du nœud dont la pile compilée est `stack` (de la racine au nœud), dans l'ordre
    /// du contrat : celles écrites sur le nœud, celles venues d'un `uses` ou d'un `refine`, puis
    /// celles venues d'un `augment` (`augments`, déjà lues côté compilé).
    pub(crate) fn node_extensions(
        &self,
        stack: &[CompiledFrame],
        module_node: &str,
        augments: &[CompiledExtension],
    ) -> Vec<UsageExtension> {
        let mut output = Vec::new();
        let Some(last) = stack.last() else {
            return output;
        };
        if let Some(p) = self.nodes.get(&last.key) {
            output.extend(p.exts.iter().filter_map(|e| self.usage(e, 0)));
        }
        self.add_uses(stack, module_node, &mut output);
        self.add_augments(&last.name, augments, &mut output);
        output
    }

    /// Classe (b) : instances écrites sous les `uses` et les `refine` qui ont produit le nœud.
    fn add_uses(
        &self,
        stack: &[CompiledFrame],
        module_node: &str,
        output: &mut Vec<UsageExtension>,
    ) {
        for j in (0..stack.len()).rev() {
            let cj = &stack[j];
            if cj.implicit {
                continue;
            }
            let Some(g) = self
                .nodes
                .get(&cj.key)
                .and_then(|p| p.parent)
                .filter(|&p| self.is_grouping(p))
            else {
                continue;
            };
            let site = stack[..j].iter().rev().find(|c| !c.implicit);
            let Some(chain) = self.chain_uses(g, site, module_node, 0) else {
                continue;
            };
            let path: Vec<&str> = stack[j..]
                .iter()
                .filter(|c| !c.implicit)
                .map(|c| c.name.as_str())
                .collect();
            let is_last = j + 1 == stack.len();
            for u in chain {
                let Some(bare) = self.nodes.get(&u) else {
                    continue;
                };
                if is_last {
                    output.extend(bare.exts.iter().filter_map(|e| self.usage(e, 0)));
                }
                for (target, exts) in &bare.refines {
                    let step: Vec<&str> = target
                        .split('/')
                        .map(|s| s.rsplit(':').next().unwrap_or(s))
                        .collect();
                    if step == path {
                        output.extend(exts.iter().filter_map(|e| self.usage(e, 0)));
                    }
                }
            }
        }
    }

    /// Classe (c) : instances venues d'un `augment`, dans l'ordre du module qui contient chaque
    /// `augment`. Les sous-instructions sont reprises du texte parsé quand l'`augment` est retrouvé.
    fn add_augments(
        &self,
        node_name: &str,
        augments: &[CompiledExtension],
        output: &mut Vec<UsageExtension>,
    ) {
        let mut sort: Vec<&CompiledExtension> = augments.iter().collect();
        sort.sort_by(|a, b| a.module_write.cmp(&b.module_write));
        let mut used_list: HashSet<(usize, usize)> = HashSet::new();
        for e in sort {
            let found = self.augment_found(node_name, e, &mut used_list);
            output.push(found.unwrap_or_else(|| {
                UsageExtension::new_value(
                    &e.module,
                    &e.name,
                    &e.namespace,
                    e.argument.as_deref(),
                    Vec::new(),
                    Vec::new(),
                )
            }));
        }
    }

    /// L'instance du texte parsé qui correspond à `e`, dans un `augment` du module d'écriture dont
    /// la cible se termine par `node_name` ; chaque instance du texte ne sert qu'une fois.
    fn augment_found(
        &self,
        node_name: &str,
        e: &CompiledExtension,
        used_list: &mut HashSet<(usize, usize)>,
    ) -> Option<UsageExtension> {
        for &a in &self.augments {
            let Some(na) = self.nodes.get(&a) else {
                continue;
            };
            let written_in = self
                .modules
                .get(&na.module)
                .and_then(|m| self.modules.get(&m.principal))
                .map(|p| p.name.as_str());
            if written_in != Some(e.module_write.as_str()) || last_step(&na.name) != node_name {
                continue;
            }
            for (i, x) in na.exts.iter().enumerate() {
                if used_list.contains(&(a, i)) {
                    continue;
                }
                if let Some(u) = self.usage(x, 0)
                    && u.module == e.module
                    && u.name == e.name
                    && u.argument == e.argument
                {
                    used_list.insert((a, i));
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
// Le contrôle de `InvalidExtension` (contrat WP301, §2.4) se fait donc ici, sur le texte des
// modules : un énoncé dont le mot-clé porte un préfixe est une instance d'extension, où qu'il soit.

/// Une instruction YANG lue dans un texte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Instruction {
    /// Mot-clé.
    pub word: String,
    /// Argument (morceaux `"a" + "b"` joints), `None` s'il n'y en a pas.
    pub argument: Option<String>,
    /// Ligne du mot-clé, à partir de 1.
    pub line: u32,
    /// Sous-instructions, dans l'ordre du texte.
    pub children: Vec<Instruction>,
}

/// Un jeton lexical YANG.
enum Token {
    /// Mot sans guillemets.
    Word(String),
    /// Chaîne entre guillemets.
    Text(String),
    /// `;`.
    End,
    /// `{`.
    Open,
    /// `}`.
    Closed,
    /// `+` (concaténation de chaînes).
    More,
}

/// Imbrication maximale acceptée d'un texte YANG.
const NESTING_MAX: usize = 256;

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '{' | '}' | '"' | '\'')
}

/// Coupe un texte YANG en jetons (commentaires retirés). `None` si le texte est mal formé
/// (chaîne ou commentaire non fermé).
fn tokens(text: &str) -> Option<Vec<(Token, u32)>> {
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut line: u32 = 1;
    let mut output: Vec<(Token, u32)> = Vec::new();
    while i < c.len() {
        let cur_path = c[i];
        let next = c.get(i + 1).copied();
        match cur_path {
            '\n' => {
                line = line.saturating_add(1);
                i += 1;
            }
            ';' => {
                output.push((Token::End, line));
                i += 1;
            }
            '{' => {
                output.push((Token::Open, line));
                i += 1;
            }
            '}' => {
                output.push((Token::Closed, line));
                i += 1;
            }
            '/' if next == Some('/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            '/' if next == Some('*') => {
                i += 2;
                loop {
                    match (c.get(i), c.get(i + 1)) {
                        (Some('*'), Some('/')) => {
                            i += 2;
                            break;
                        }
                        (Some(x), _) => {
                            if *x == '\n' {
                                line = line.saturating_add(1);
                            }
                            i += 1;
                        }
                        (None, _) => return None,
                    }
                }
            }
            '"' | '\'' => {
                let start = line;
                let mut s = String::new();
                i += 1;
                loop {
                    match c.get(i) {
                        None => return None,
                        Some(&q) if q == cur_path => {
                            i += 1;
                            break;
                        }
                        Some('\\') if cur_path == '"' => {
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
                                line = line.saturating_add(1);
                            }
                            s.push(x);
                            i += 1;
                        }
                    }
                }
                output.push((Token::Text(s), start));
            }
            x if x.is_whitespace() => i += 1,
            _ => {
                let start = i;
                while i < c.len()
                    && !is_separator(c[i])
                    && !(c[i] == '/' && matches!(c.get(i + 1), Some('/' | '*')))
                {
                    i += 1;
                }
                let word: String = c[start..i].iter().collect();
                if word == "+" {
                    output.push((Token::More, line));
                } else {
                    output.push((Token::Word(word), line));
                }
            }
        }
    }
    Some(output)
}

fn attach(
    finished: Instruction,
    stack: &mut [Instruction],
    root: &mut Option<Instruction>,
) -> Option<()> {
    if let Some(parent) = stack.last_mut() {
        parent.children.push(finished);
        Some(())
    } else if root.is_none() {
        *root = Some(finished);
        Some(())
    } else {
        None
    }
}

/// Lit un texte YANG : l'unique énoncé de premier niveau (`module` ou `submodule`), avec tous ses
/// descendants. `None` si le texte n'a pas la forme d'un énoncé YANG.
pub(crate) fn parse(text: &str) -> Option<Instruction> {
    let jt = tokens(text)?;
    let mut i = 0;
    let mut stack: Vec<Instruction> = Vec::new();
    let mut root: Option<Instruction> = None;
    while i < jt.len() {
        match &jt[i].0 {
            Token::Closed => {
                let finished = stack.pop()?;
                i += 1;
                attach(finished, &mut stack, &mut root)?;
            }
            Token::Word(m) => {
                let mut st = Instruction {
                    word: m.clone(),
                    argument: None,
                    line: jt[i].1,
                    children: Vec::new(),
                };
                i += 1;
                if let Some((Token::Word(a) | Token::Text(a), _)) = jt.get(i) {
                    let mut arg = a.clone();
                    i += 1;
                    while matches!(jt.get(i), Some((Token::More, _))) {
                        match jt.get(i + 1) {
                            Some((Token::Text(b) | Token::Word(b), _)) => {
                                arg.push_str(b);
                                i += 2;
                            }
                            _ => return None,
                        }
                    }
                    st.argument = Some(arg);
                }
                match jt.get(i) {
                    Some((Token::End, _)) => {
                        i += 1;
                        attach(st, &mut stack, &mut root)?;
                    }
                    Some((Token::Open, _)) => {
                        i += 1;
                        if stack.len() >= NESTING_MAX {
                            return None;
                        }
                        stack.push(st);
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    if stack.is_empty() { root } else { None }
}

/// Les textes YANG des modules et sous-modules disponibles.
pub(crate) trait TextSource {
    /// Le texte du module ou du sous-module `name`, à la révision demandée, sinon la plus récente.
    /// `None` si ce texte n'est pas disponible.
    fn text(&self, name: &str, revision: Option<&str>) -> Option<String>;
}

/// Argument du premier sous-énoncé de mot-clé `word`.
fn argument_of<'a>(i: &'a Instruction, word: &str) -> Option<&'a str> {
    i.children
        .iter()
        .find(|c| c.word == word)
        .and_then(|c| c.argument.as_deref())
}

/// Révision la plus récente d'un module ou sous-module lu.
fn revision_of(i: &Instruction) -> Option<String> {
    i.children
        .iter()
        .filter(|c| c.word == "revision")
        .filter_map(|c| c.argument.clone())
        .max()
}

/// `(préfixed, module, révision)` de chaque `import`.
fn imports_of(i: &Instruction) -> Vec<(String, String, Option<String>)> {
    i.children
        .iter()
        .filter(|c| c.word == "import")
        .filter_map(|c| {
            let name = c.argument.clone()?;
            let path_prefix = argument_of(c, "prefix")?.to_owned();
            Some((
                path_prefix,
                name,
                argument_of(c, "revision-date").map(str::to_owned),
            ))
        })
        .collect()
}

/// `(name, révision)` de chaque `include`.
fn includes_of(i: &Instruction) -> Vec<(String, Option<String>)> {
    i.children
        .iter()
        .filter(|c| c.word == "include")
        .filter_map(|c| {
            Some((
                c.argument.clone()?,
                argument_of(c, "revision-date").map(str::to_owned),
            ))
        })
        .collect()
}

/// Lecteur de textes avec mémoire.
struct Control<'a> {
    source: &'a dyn TextSource,
    cache: HashMap<(String, Option<String>), Option<Rc<Instruction>>>,
    with_lines: bool,
}

impl Control<'_> {
    fn do_load(&mut self, name: &str, revision: Option<&str>) -> Option<Rc<Instruction>> {
        let key = (name.to_owned(), revision.map(str::to_owned));
        if let Some(v) = self.cache.get(&key) {
            return v.clone();
        }
        let lu = self
            .source
            .text(name, revision)
            .and_then(|t| parse(&t))
            .map(Rc::new);
        self.cache.insert(key, lu.clone());
        lu
    }

    /// Les sous-modules d'un texte (en profondeur, dans l'ordre des `include`).
    fn sub_modules(&mut self, root: &Instruction) -> Vec<Rc<Instruction>> {
        let mut seen_items: HashSet<String> = HashSet::new();
        let mut output = Vec::new();
        let mut stack: Vec<(String, Option<String>)> =
            includes_of(root).into_iter().rev().collect();
        while let Some((name, rev)) = stack.pop() {
            if output.len() >= 1024 || !seen_items.insert(name.clone()) {
                continue;
            }
            if let Some(sub) = self.do_load(&name, rev.as_deref()) {
                stack.extend(includes_of(&sub).into_iter().rev());
                output.push(sub);
            }
        }
        output
    }

    /// Les `extension` d'un module (et de ses sous-modules) : `(name, a one argument)`. `None` si le
    /// texte du module n'est pas disponible.
    fn definitions(&mut self, name: &str, revision: Option<&str>) -> Option<Vec<(String, bool)>> {
        let tree = self.do_load(name, revision)?;
        let mut texts = vec![Rc::clone(&tree)];
        texts.extend(self.sub_modules(&tree));
        let mut output = Vec::new();
        for t in texts {
            for c in t.children.iter().filter(|c| c.word == "extension") {
                if let Some(n) = &c.argument {
                    output.push((n.clone(), c.children.iter().any(|x| x.word == "argument")));
                }
            }
        }
        Some(output)
    }

    /// Contrôle toutes les instances d'un texte (module ou sous-module).
    fn verify_text(
        &mut self,
        tree: &Instruction,
        principal: &str,
        revision_principal: Option<&str>,
    ) -> Option<YangError> {
        let text_name = tree.argument.clone().unwrap_or_default();
        let own_prefix: Option<String> = if tree.word == "submodule" {
            tree
                .children
                .iter()
                .find(|c| c.word == "belongs-to")
                .and_then(|b| argument_of(b, "prefix"))
                .map(str::to_owned)
        } else {
            argument_of(tree, "prefix").map(str::to_owned)
        };
        let imports = imports_of(tree);
        let mut stack: Vec<&Instruction> = tree.children.iter().rev().collect();
        while let Some(s) = stack.pop() {
            if let Some((p, local)) = s.word.split_once(':')
                && let Some(e) = self.verify_instance(
                    s,
                    (p, local),
                    &text_name,
                    (own_prefix.as_deref(), principal, revision_principal),
                    &imports,
                )
            {
                return Some(e);
            }
            stack.extend(s.children.iter().rev());
        }
        None
    }

    fn verify_instance(
        &mut self,
        s: &Instruction,
        (path_prefix, local): (&str, &str),
        text_name: &str,
        (own_prefix, principal, revision_principal): (Option<&str>, &str, Option<&str>),
        imports: &[(String, String, Option<String>)],
    ) -> Option<YangError> {
        let with_lines = self.with_lines;
        let error = |reason: ExtensionReason| YangError::InvalidExtension {
            module: text_name.to_owned(),
            extension: s.word.clone(),
            reason,
            line: with_lines.then_some(s.line),
        };
        let (module, revision): (String, Option<String>) = if Some(path_prefix) == own_prefix {
            (principal.to_owned(), revision_principal.map(str::to_owned))
        } else if let Some((_, name, rev)) = imports.iter().find(|(x, _, _)| x == path_prefix) {
            (name.clone(), rev.clone())
        } else {
            return Some(error(ExtensionReason::NotDefined));
        };
        // Module dont le texte manque (module interne de libyang, par exemple) : on ne juge pas.
        let definitions = self.definitions(&module, revision.as_deref())?;
        let Some((_, with_argument)) = definitions.iter().find(|(n, _)| n == local) else {
            return Some(error(ExtensionReason::NotDefined));
        };
        match (*with_argument, s.argument.is_some()) {
            (true, false) => Some(error(ExtensionReason::MissingArgument)),
            (false, true) => Some(error(ExtensionReason::UnexpectedArgument)),
            _ => None,
        }
    }
}

/// Contrôle de forme de toutes les instances d'extension des modules `roots` et de leurs
/// imports (`(name, révision)`), dans l'ordre de `YangContext::modules()` (nom puis révision),
/// puis dans l'ordre du texte (module, puis sous-modules dans l'ordre des `include`).
///
/// Les modules dont le texte n'est pas disponible sont ignorés : on ne juge que ce qu'on lit.
/// `with_lines` : le texte lu est celui de l'auteur (les numéros de ligne sont fiables).
pub(crate) fn check(
    source: &dyn TextSource,
    roots: &[(String, Option<String>)],
    with_lines: bool,
) -> Option<YangError> {
    let mut c = Control {
        source,
        cache: HashMap::new(),
        with_lines,
    };
    let mut to_see: Vec<(String, Option<String>)> = roots.to_vec();
    let mut seen_items: HashSet<(String, Option<String>)> = HashSet::new();
    let mut modules: BTreeMap<(String, Option<String>), Rc<Instruction>> = BTreeMap::new();
    while let Some(k) = to_see.pop() {
        if !seen_items.insert(k.clone()) {
            continue;
        }
        let Some(tree) = c.do_load(&k.0, k.1.as_deref()) else {
            continue;
        };
        if tree.word != "module" {
            continue;
        }
        let name = tree.argument.clone().unwrap_or_else(|| k.0.clone());
        for (_, imp, rev) in imports_of(&tree) {
            to_see.push((imp, rev));
        }
        let rev = revision_of(&tree);
        modules.entry((name, rev)).or_insert(tree);
    }
    for ((name, rev), tree) in &modules {
        let mut texts = vec![Rc::clone(tree)];
        texts.extend(c.sub_modules(tree));
        for t in texts {
            if let Some(e) = c.verify_text(&t, name, rev.as_deref()) {
                return Some(e);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{ContextBuilder, FormatSource};

    /// Textes en mémoire : `(name, révision, text)`.
    struct Memory(Vec<(String, Option<String>, String)>);

    impl Memory {
        fn new_value(texts: &[(&str, &str)]) -> Memory {
            Memory(
                texts
                    .iter()
                    .map(|(n, t)| ((*n).to_owned(), None, (*t).to_owned()))
                    .collect(),
            )
        }
    }

    impl TextSource for Memory {
        fn text(&self, name: &str, revision: Option<&str>) -> Option<String> {
            self.0
                .iter()
                .filter(|(n, r, _)| n == name && (revision.is_none() || r.as_deref() == revision))
                .max_by(|a, b| a.1.cmp(&b.1))
                .map(|(_, _, t)| t.clone())
        }
    }

    const DEF: &str = "module d {\n  namespace \"urn:d\";\n  prefix d;\n  extension avec { argument a; }\n  extension sans;\n}\n";

    fn module_text(name: &str, body: &str) -> String {
        format!(
            "module {name} {{\n  namespace \"urn:{name}\";\n  prefix own;\n  import d {{ prefix p; }}\n{body}\n}}\n"
        )
    }

    fn error_of(
        texts: &[(&str, &str)],
        roots: &[&str],
    ) -> Option<(String, String, ExtensionReason, Option<u32>)> {
        let m = Memory::new_value(texts);
        let roots: Vec<(String, Option<String>)> =
            roots.iter().map(|r| ((*r).to_owned(), None)).collect();
        match check(&m, &roots, true) {
            Some(YangError::InvalidExtension {
                module,
                extension,
                reason,
                line,
            }) => Some((module, extension, reason, line)),
            Some(other) => panic!("autre erreur : {other:?}"),
            None => None,
        }
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn parse_reads_comments_strings_and_concatenation() {
        let t = "// commentaire\nmodule m { /* bloc\n sur deux lignes */\n  a \"x\" + 'y' + z;\n  b \"l1\\nl2 \\\"q\\\" \\\\\";\n  c { d; }\n}\n";
        let m = parse(t).expect("texte lisible");
        assert_eq!(m.word, "module");
        assert_eq!(m.argument, Some("m".to_owned()));
        assert_eq!(m.line, 2);
        assert_eq!(m.children.len(), 3);
        assert_eq!(m.children[0].argument, Some("xyz".to_owned()));
        assert_eq!(m.children[0].line, 4);
        assert_eq!(m.children[1].argument, Some("l1\nl2 \"q\" \\".to_owned()));
        assert_eq!(m.children[2].argument, None);
        assert_eq!(m.children[2].children.len(), 1);
        assert_eq!(m.children[2].children[0].word, "d");
        // Un faux commentaire dans une chaîne ne coupe rien.
        let u = parse("module m { a \"http://x\"; }").expect("lisible");
        assert_eq!(u.children[0].argument, Some("http://x".to_owned()));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn parse_rejects_malformed_texts() {
        let too_deep = format!("{}{}", "a {".repeat(300), "}".repeat(300));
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
            too_deep.as_str(),
        ] {
            assert!(parse(t).is_none(), "devrait être refusé : {t:?}");
        }
    }

    // exigence: RFC7950-7.19-MUST-2
    #[test]
    fn control_missing_unexpected_argument_and_undefined() {
        let faults = [
            (
                "container c { p:avec; }",
                "p:avec",
                ExtensionReason::MissingArgument,
            ),
            (
                "container c { p:sans \"x\"; }",
                "p:sans",
                ExtensionReason::UnexpectedArgument,
            ),
            (
                "container c { p:inconnue; }",
                "p:inconnue",
                ExtensionReason::NotDefined,
            ),
            (
                "container c { q:avec \"x\"; }",
                "q:avec",
                ExtensionReason::NotDefined,
            ),
            (
                "own:locale \"x\";",
                "own:locale",
                ExtensionReason::NotDefined,
            ),
            (
                "description \"p:sans x\"; container c { leaf f { type string; p:avec \"1\" { p:sans \"2\"; } } }",
                "p:sans",
                ExtensionReason::UnexpectedArgument,
            ),
        ];
        for (body, ecrite, reason) in faults {
            let m = module_text("m", body);
            let (module, extension, r, line) =
                error_of(&[("d", DEF), ("m", &m)], &["m"]).expect("une erreur");
            assert_eq!(module, "m", "{body}");
            assert_eq!(extension, ecrite, "{body}");
            assert_eq!(r, reason, "{body}");
            assert_eq!(line, Some(5), "{body}");
        }
        // Aucune faute : extensions bien formées, y compris une extension locale.
        let ok = module_text(
            "m",
            "extension loc { argument x; }\ncontainer c { p:avec \"1\"; p:sans; own:loc \"2\"; }",
        );
        assert!(error_of(&[("d", DEF), ("m", &ok)], &["m"]).is_none());
        // Un module sans extension ni import n'a rien à contrôler.
        assert!(
            error_of(
                &[("n", "module n { namespace \"urn:n\"; prefix n; }")],
                &["n"]
            )
            .is_none()
        );
    }

    // exigence: RFC7950-6.3.1-MUST-1
    #[test]
    fn control_ignores_what_it_cannot_read() {
        // Le module importé n'a pas de texte (module interne de libyang, par exemple) : on ne juge pas.
        let m = module_text("m", "container c { p:quelconque \"x\"; }");
        assert!(error_of(&[("m", &m)], &["m"]).is_none());
        // Racine absente, ou texte qui n'est pas un module : ignorés.
        assert!(error_of(&[], &["absent"]).is_none());
        assert!(
            error_of(
                &[("s", "submodule s { belongs-to m { prefix m; } }")],
                &["s"]
            )
            .is_none()
        );
        assert!(error_of(&[("x", "module x { a ")], &["x"]).is_none());
    }

    // exigence: RFC7950-6.3.1-MUST-2
    #[test]
    fn control_sub_module_and_module_order() {
        let parent = "module par {\n namespace \"urn:par\";\n prefix par;\n import d { prefix p; }\n include sub;\n container z { p:avec \"1\"; }\n}\n";
        // Le sous-module n'a pas l'import du parent : `p` y est inconnu.
        let sub =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { p:avec \"1\"; }\n}\n";
        let (module, extension, reason, line) =
            error_of(&[("d", DEF), ("par", parent), ("sub", sub)], &["par"]).expect("une erreur");
        assert_eq!((module.as_str(), extension.as_str()), ("sub", "p:avec"));
        assert_eq!(reason, ExtensionReason::NotDefined);
        assert_eq!(line, Some(3));
        // Le préfixe de `belongs-to` désigne le module parent, qui déclare l'extension.
        let parent_ok = "module par {\n namespace \"urn:par\";\n prefix par;\n include sub;\n extension e { argument a; }\n}\n";
        let sub_ok =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { par:e; }\n}\n";
        let (module, _, reason, _) =
            error_of(&[("par", parent_ok), ("sub", sub_ok)], &["par"]).expect("une erreur");
        assert_eq!(module, "sub");
        assert_eq!(reason, ExtensionReason::MissingArgument);
        // Deux modules fautifs : le premier par nom, quel que soit l'ordre des racines.
        let b = module_text("b", "container c { p:sans \"x\"; }");
        let a = module_text("a", "container c { p:avec; }");
        for roots in [["b", "a"], ["a", "b"]] {
            let (module, _, reason, _) =
                error_of(&[("d", DEF), ("b", &b), ("a", &a)], &roots).expect("une erreur");
            assert_eq!(module, "a");
            assert_eq!(reason, ExtensionReason::MissingArgument);
        }
    }

    /// Un arbre parsé à la main : module `m` (clé 1) qui importe `d` (clé 2, extension `e`).
    fn tree_by_hand() -> RawTree {
        let mut tree = RawTree::default();
        tree.add_module(
            2,
            RawModule {
                name: "d".to_owned(),
                path_prefix: "d".to_owned(),
                namespace: "urn:d".to_owned(),
                principal: 2,
                extensions: vec![
                    ("e".to_owned(), Some("a".to_owned())),
                    ("f".to_owned(), None),
                ],
                ..RawModule::default()
            },
        );
        tree.add_module(
            1,
            RawModule {
                name: "m".to_owned(),
                path_prefix: "m".to_owned(),
                namespace: "urn:m".to_owned(),
                principal: 1,
                imports: vec![("d".to_owned(), 2)],
                groupings: vec![10],
                ..RawModule::default()
            },
        );
        tree
    }

    fn ext(word: &str, argument: Option<&str>, children: Vec<RawInstruction>) -> RawInstruction {
        RawInstruction {
            word: word.to_owned(),
            argument: argument.map(str::to_owned),
            module: 1,
            children,
        }
    }

    fn node(kind: RawKind, name: &str, parent: Option<usize>) -> RawNode {
        RawNode {
            kind,
            name: name.to_owned(),
            parent,
            module: 1,
            groupings: Vec::new(),
            exts: Vec::new(),
            refines: Vec::new(),
        }
    }

    fn frame(key: usize, name: &str) -> CompiledFrame {
        CompiledFrame {
            key,
            name: name.to_owned(),
            implicit: false,
        }
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn tree_resolves_instances_and_their_sub_instructions() {
        let mut tree = tree_by_hand();
        let mut c = node(RawKind::Other, "", None);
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
        tree.add_node(5, c);
        tree.finish();
        let u = tree.node_extensions(&[frame(5, "c")], "m", &[]);
        assert_eq!(u.len(), 1, "{u:?}");
        assert_eq!(u[0].module(), "d");
        assert_eq!(u[0].namespace(), "urn:d");
        assert_eq!(u[0].argument(), Some("a1"));
        assert_eq!(
            u[0].instructions_yang(),
            [("description".to_owned(), Some("texte".to_owned()))]
        );
        let niveau2 = &u[0].sub_instructions()[0];
        assert_eq!(niveau2.argument(), Some("a2"));
        let niveau3 = &niveau2.sub_instructions()[0];
        assert_eq!(niveau3.argument(), Some("a3"));
        assert_eq!(niveau3.sub_instructions()[0].name(), "f");
        assert_eq!(niveau3.sub_instructions()[0].argument(), None);
        // Un nœud sans énoncé parsé, ou une pile vide, n'a aucune instance.
        assert!(
            tree
                .node_extensions(&[frame(99, "x")], "m", &[])
                .is_empty()
        );
        assert!(tree.node_extensions(&[], "m", &[]).is_empty());
        // Définitions : dans l'ordre du texte ; module inconnu : aucune.
        let defs = tree.definitions(2);
        assert_eq!(defs.len(), 2);
        assert_eq!((defs[0].name(), defs[0].argument()), ("e", Some("a")));
        assert_eq!((defs[1].name(), defs[1].argument()), ("f", None));
        assert!(tree.definitions(777).is_empty());
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn tree_uses_refine_and_augment_in_order_contract() {
        let mut tree = tree_by_hand();
        // grouping g (10) { container c (11) { leaf x (12) } }
        let mut g = node(RawKind::Grouping, "g", None);
        g.groupings = Vec::new();
        tree.add_node(10, g);
        tree.add_node(11, node(RawKind::Other, "", Some(10)));
        tree.add_node(12, node(RawKind::Other, "", Some(11)));
        // container r (20) { uses g { d:e "du-uses"; refine "c/x" { d:e "du-refine"; } } }
        tree.add_node(20, node(RawKind::Other, "", None));
        let mut u = node(RawKind::Uses, "g", Some(20));
        u.exts = vec![ext("d:e", Some("du-uses"), Vec::new())];
        u.refines = vec![(
            "m:c/m:x".to_owned(),
            vec![ext("d:e", Some("du-refine"), Vec::new())],
        )];
        tree.add_node(21, u);
        // augment "/m:r/c" { d:f; } écrit dans le module m.
        let mut a = node(RawKind::Augment, "/m:r/m:c", None);
        a.exts = vec![ext("d:f", None, vec![ext("d:f", None, Vec::new())])];
        tree.add_node(30, a);
        tree.finish();
        let stack_c = [frame(20, "r"), frame(11, "c")];
        let stack_x = [frame(20, "r"), frame(11, "c"), frame(12, "x")];
        let augment = CompiledExtension {
            module_write: "m".to_owned(),
            module: "d".to_owned(),
            name: "f".to_owned(),
            namespace: "urn:d".to_owned(),
            argument: None,
        };
        let on_c = tree.node_extensions(&stack_c, "m", std::slice::from_ref(&augment));
        let names: Vec<_> = on_c.iter().map(|e| (e.name(), e.argument())).collect();
        assert_eq!(names, [("e", Some("du-uses")), ("f", None)]);
        // Les sous-instructions de l'`augment` viennent du texte parsé.
        assert_eq!(on_c[1].sub_instructions().len(), 1);
        // Le `refine` ne touche que `x`, le `uses` seulement le nœud de premier niveau.
        let on_x = tree.node_extensions(&stack_x, "m", &[]);
        let names: Vec<_> = on_x.iter().map(|e| e.argument()).collect();
        assert_eq!(names, [Some("du-refine")]);
        // Un `augment` qu'on ne retrouve pas dans le texte garde ses champs compilés.
        let other = CompiledExtension {
            argument: Some("v".to_owned()),
            ..augment
        };
        let only = tree.node_extensions(&[frame(99, "zz")], "m", &[other]);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].argument(), Some("v"));
        assert!(only[0].sub_instructions().is_empty());
        // Un `case` abrégé (implicite) entre le site et le nœud ne change rien.
        let implicit = CompiledFrame {
            key: 0,
            name: "cas".to_owned(),
            implicit: true,
        };
        let with_case = [frame(20, "r"), implicit, frame(11, "c")];
        let on_c = tree.node_extensions(&with_case, "m", &[]);
        assert_eq!(
            on_c.iter().map(|e| e.argument()).collect::<Vec<_>>(),
            [Some("du-uses")]
        );
        // `uses` écrit au premier niveau du module : il ne vaut que pour les nœuds de ce module.
        let mut root = node(RawKind::Uses, "g", None);
        root.exts = vec![ext("d:e", Some("racine"), Vec::new())];
        tree.add_node(40, root);
        tree.finish();
        let first_level = [frame(11, "c")];
        let m = tree.node_extensions(&first_level, "m", &[]);
        assert_eq!(
            m.iter().map(|e| e.argument()).collect::<Vec<_>>(),
            [Some("racine")]
        );
        assert!(
            tree
                .node_extensions(&first_level, "autre", &[])
                .is_empty()
        );
    }

    // exigence: RFC7950-6.3.1-MUST-1
    #[test]
    fn last_step_ignores_prefixes_and_path() {
        assert_eq!(last_step("/a:b/c:d"), "d");
        assert_eq!(last_step("d"), "d");
        assert_eq!(last_step("a/b"), "b");
        assert_eq!(last_step(""), "");
    }

    /// Contexte compilé depuis des textes (module `d` des extensions + corps du module `m`).
    fn context(body: &str) -> crate::context::YangContext {
        let m = module_text("m", body);
        ContextBuilder::new()
            .add_module_text(DEF, FormatSource::Yang)
            .and_then(|b| b.add_module_text(&m, FormatSource::Yang))
            .and_then(ContextBuilder::compile)
            .expect("modules valides")
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn node_and_module_without_extension() {
        let c = context("container c { leaf f { type string; } }");
        let n = c.node("/m:c").expect("nœud");
        assert!(n.extensions().is_empty());
        assert!(n.extension("d", "avec").is_none());
        assert_eq!(n.service_point(), None);
        assert!(c.service_points().is_empty());
        assert!(c.nodes_with_extension("d", "avec").is_empty());
        // `m` ne déclare aucune extension ; `d` en déclare deux, dans l'ordre du texte.
        assert!(c.definitions_extensions("m").is_empty());
        let defs = c.definitions_extensions("d");
        assert_eq!(
            defs,
            [
                DefinitionExtension::new_value("d", "avec", Some("a")),
                DefinitionExtension::new_value("d", "sans", None),
            ]
        );
    }

    // exigence: RFC7950-7.19-MUST-1
    #[test]
    fn extension_nested_on_three_levels_argument_empty_and_utf8() {
        let c = context(
            "container c {\n  p:avec \"\" {\n    p:avec \"é–ß\" {\n      p:avec \"\" { p:sans; }\n    }\n  }\n  leaf f { type string; }\n}",
        );
        let e = c
            .node("/m:c")
            .expect("nœud")
            .extension("d", "avec")
            .expect("extension");
        assert_eq!(e.argument(), Some(""));
        let n2 = &e.sub_instructions()[0];
        assert_eq!(n2.argument(), Some("é–ß"));
        let n3 = &n2.sub_instructions()[0];
        assert_eq!(n3.argument(), Some(""));
        assert_eq!(n3.sub_instructions()[0].name(), "sans");
        assert!(n3.sub_instructions()[0].sub_instructions().is_empty());
        assert_eq!(c.nodes_with_extension("d", "avec").len(), 1);
        assert_eq!(c.nodes_with_extension("d", "sans").len(), 0);
    }
}
