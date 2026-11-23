//! YANG extensions recognized by module M1 (contract of WP301).
//!
//! An **extension** (RFC 7950 §6.3.1, §7.19) is a keyword added to YANG by a module:
//! `extension servicepoint { argument name; }`. It is always used with the prefix of the module
//! that defines it: `ncs:servicepoint "l3vpn";`.
//!
//! This file provides three things:
//!
//! - the types [`DefinitionExtension`] (what a module declares) and [`UsageExtension`] (an
//!   instance written on a node);
//! - methods added to [`NodeSchema`] and to [`YangContext`] to find the extension
//!   instances of a schema, including `ncs:servicepoint` ([`NodeSchema::service_point`]);
//! - the constants [`MODULE_TAILF_NCS`] and [`EXTENSION_SERVICEPOINT`].
//!
//! # What M1 does and does not do
//!
//! M1 **reads** the extensions and checks their form at `compile()` (extension defined, argument
//! present or absent according to the definition: [`YangError::InvalidExtension`]). It interprets only
//! `servicepoint`; any other extension is only listed, with no effect on the
//! schema or on the context fingerprint.
//!
//! The full rules (order, `uses`, `augment`, edge cases) are in the WP301
//! contract proposal, section 2; the invariants `E1` to `E8` are numbered there.
//!
//! # Example
//!
//! ```no_run
//! use nos_yang::extensions::{EXTENSION_SERVICEPOINT, MODULE_TAILF_NCS};
//! # fn example(ctx: &nos_yang::context::YangContext) {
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
use crate::errors::{ExtensionReason, YangError};
use crate::schema::{NodeKind, NodeSchema};

/// Name of the module that defines `servicepoint` (the **module name**, not its prefix `ncs`).
pub const MODULE_TAILF_NCS: &str = "tailf-ncs";

/// Name of the project's own module that defines the same `servicepoint` extension (neutral stub, no
/// Tail-f content). A service model may import either module.
pub const MODULE_NOS_SERVICES_STUB: &str = "nos-services-stub";

/// Local name of the extension that designates a service point.
pub const EXTENSION_SERVICEPOINT: &str = "servicepoint";

/// An extension declared by a module (`extension name { argument arg; }`).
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
    /// Module that declares the extension.
    module: String,
    /// Local name of the extension.
    name: String,
    /// Name of the declared argument, `None` if the extension has no `argument`.
    argument: Option<String>,
}

impl DefinitionExtension {
    /// Builds a definition, with no checks at all (for
    /// tests and callers that build values by hand).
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

    /// Name of the module that declares the extension (for an extension declared in a submodule:
    /// the module it belongs to).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::new_value("m", "e", None).module(), "m");
    /// ```
    pub fn module(&self) -> &str {
        &self.module
    }

    /// Local name of the extension (without prefix).
    ///
    /// ```
    /// use nos_yang::extensions::DefinitionExtension;
    ///
    /// assert_eq!(DefinitionExtension::new_value("m", "e", None).name(), "e");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Name of the argument declared by `argument`, `None` if the extension has none.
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

/// An extension instance written in a model, for example `ncs:servicepoint "l3vpn";`.
///
/// The instance is designated by the module that **defines** the extension, never by the prefix written
/// in the text: two models that import `tailf-ncs` under different prefixes give the
/// same value. The argument is the final string (quotes removed, `"a" + "b"`
/// pieces concatenated), with no other transformation: the empty string and UTF-8 are kept as they are.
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
    /// Module that defines the extension.
    module: String,
    /// Local name of the extension.
    name: String,
    /// Namespace of the module that defines the extension.
    namespace: String,
    /// Argument of the instance, `None` if the instance has none.
    argument: Option<String>,
    /// Sub-statements that are themselves extension instances, in text order.
    sub_instructions: Vec<UsageExtension>,
    /// Ordinary YANG sub-statements (keyword, argument), in text order.
    instructions_yang: Vec<(String, Option<String>)>,
}

impl UsageExtension {
    /// Builds an instance, with no checks at all (for
    /// tests and callers that build values by hand).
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

    /// Name of the module that **defines** the extension (never the prefix written in the text).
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

    /// Local name of the extension (without prefix).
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

    /// Namespace of the module that defines the extension.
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

    /// Argument of the instance: `None` if the extension has no argument, `Some("")` for an
    /// empty argument written `""`.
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

    /// The sub-statements that are themselves extension instances, in text order.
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

    /// The ordinary YANG sub-statements (keyword, argument), in text order. Only the
    /// first level is returned: the children of these statements are not.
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
    ///     vec![("description".to_owned(), Some("text".to_owned()))],
    /// );
    /// assert_eq!(u.instructions_yang().len(), 1);
    /// ```
    pub fn instructions_yang(&self) -> &[(String, Option<String>)] {
        &self.instructions_yang
    }
}

impl<'c> NodeSchema<'c> {
    /// All extension instances carried by the node, after expansion of `uses` and
    /// of `augment`. Never an error: empty list if the node carries none.
    ///
    /// Order: first the instances written on the node itself (text order), then those
    /// coming from a `uses` (written under `uses` or under a `refine`), then those
    /// coming from a `augment` that targets the node (in the order of [`YangContext::modules`]). See section 2
    /// of the WP301 proposal.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// for e in n.extensions() {
    ///     println!("{}:{} = {:?}", e.module(), e.name(), e.argument());
    /// }
    /// # }
    /// ```
    pub fn extensions(&self) -> Vec<UsageExtension> {
        self.extensions_data().to_vec()
    }

    /// The first instance of [`NodeSchema::extensions`] whose defining module
    /// is `module` and whose local name is `name`. `None` if none.
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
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

    /// The argument of `ncs:servicepoint` (module `tailf-ncs`, extension `servicepoint`) when the
    /// node is a `list` or a `container` that carries it; `None` otherwise (other kind of node,
    /// extension absent, argument absent). If the node carries several `servicepoint`, it is the
    /// first of [`NodeSchema::extensions`].
    ///
    /// ```no_run
    /// # fn example(n: nos_yang::schema::NodeSchema<'_>) {
    /// if let Some(point) = n.service_point() {
    ///     println!("point de service : {point}");
    /// }
    /// # }
    /// ```
    pub fn service_point(&self) -> Option<String> {
        if !matches!(self.kind(), NodeKind::List | NodeKind::Container { .. }) {
            return None;
        }
        self.extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT)
            .or_else(|| self.extension(MODULE_NOS_SERVICES_STUB, EXTENSION_SERVICEPOINT))
            .and_then(|u| u.argument().map(str::to_owned))
    }
}

impl YangContext {
    /// All schema nodes that carry the extension (`module` = module that defines it, `name` =
    /// local name), **in ascending order of [`SchemaNodeId::rank`](crate::context::SchemaNodeId::rank)**
    /// (document order, deterministic). Empty if no node carries it, or if the module is
    /// unknown (never an error).
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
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

    /// The service points of the schema: pairs (argument of `ncs:servicepoint`, node), in
    /// the order of [`YangContext::nodes_with_extension`]. Two nodes that carry the same point
    /// are both returned (this is not an error of M1).
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
    /// let names: Vec<String> = ctx.service_points().into_iter().map(|(p, _)| p).collect();
    /// println!("{names:?}");
    /// # }
    /// ```
    pub fn service_points(&self) -> Vec<(String, NodeSchema<'_>)> {
        let mut nodes = self.nodes_with_extension(MODULE_TAILF_NCS, EXTENSION_SERVICEPOINT);
        nodes.extend(self.nodes_with_extension(MODULE_NOS_SERVICES_STUB, EXTENSION_SERVICEPOINT));
        nodes.sort_by_key(|n| n.id().rank());
        nodes
            .into_iter()
            .filter_map(|n| n.service_point().map(|p| (p, n)))
            .collect()
    }

    /// The extensions declared by a module (`extension` of its text, then of its
    /// submodules in the order of the `include`), in text order. Empty if the module does not
    /// exist (never an error). The module is chosen as by [`YangContext::module`].
    ///
    /// ```no_run
    /// # fn example(ctx: &nos_yang::context::YangContext) {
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

    /// Top-level extension instances written directly inside a module (and its submodules),
    /// such as `ncs:plan-outline` or `ncs:service-behavior-tree`, in text order.
    pub fn module_extensions(&self, module: &str) -> Vec<UsageExtension> {
        match self.module_ref(module) {
            Some(info) => self
                .schema()
                .module_extensions(&info.name, info.revision.as_deref())
                .to_vec(),
            None => Vec::new(),
        }
    }

    /// All top-level extension instances matching `(def_module, def_name)` across all loaded
    /// modules, returned as `(declaring_module_name, UsageExtension)` in deterministic order.
    pub fn module_extensions_by_def(
        &self,
        def_module: &str,
        def_name: &str,
    ) -> Vec<(String, UsageExtension)> {
        self.schema().module_extensions_by_def(def_module, def_name)
    }
}

// ---------------------------------------------------------------------------------------------
// Copy of the parsed tree (filled by `binding.rs`) and computation of the instances of each node
// ---------------------------------------------------------------------------------------------
//
// This part is safe code: `binding.rs` copies, during `compile()`, what it reads from the
// parsed libyang tree (extension instances, `uses`, `refine`, `augment`, groupings,
// `import`, definitions of `extension`), then all the computation is done
// here, on Rust data. The `usize` keys are only identities of libyang structures, never dereferenced.

/// A copied statement: an extension instance, or a (generic) sub-statement of an instance.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawInstruction {
    /// Keyword as written (`prefix:name` for an extension instance).
    pub word: String,
    /// Argument, `None` if there is none.
    pub argument: Option<String>,
    /// Key of the module (or submodule) in whose text the statement is written.
    pub module: usize,
    /// Sub-statements, in text order.
    pub children: Vec<RawInstruction>,
}

/// The parsed-tree statements the computation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawKind {
    /// `grouping`.
    Grouping,
    /// `uses`.
    Uses,
    /// `augment`.
    Augment,
    /// Any other statement (container, list, `choice`, input, output...).
    Other,
}

/// A statement of the parsed tree: name, parent, extension instances it carries.
#[derive(Debug, Clone)]
pub(crate) struct RawNode {
    /// Kind.
    pub kind: RawKind,
    /// Name; for a `uses`, the name of the grouping; for a `augment`, the target.
    pub name: String,
    /// Parent statement (key), `None` at the first level of a module.
    pub parent: Option<usize>,
    /// Key of the module (or submodule) where the statement is written.
    pub module: usize,
    /// Groupings declared directly under the statement.
    pub groupings: Vec<usize>,
    /// Extension instances written on the statement.
    pub exts: Vec<RawInstruction>,
    /// For a `uses`: `(target, instances)` of each `refine`.
    pub refines: Vec<(String, Vec<RawInstruction>)>,
}

/// A parsed module or submodule.
#[derive(Debug, Clone, Default)]
pub(crate) struct RawModule {
    /// Name of the module or submodule.
    pub name: String,
    /// Own prefix (for a submodule: that of `belongs-to`).
    pub path_prefix: String,
    /// Namespace of the module (that of the main module for a submodule).
    pub namespace: String,
    /// Key of the main module (its own for a module).
    pub principal: usize,
    /// `(prefix, key of the imported main module)`.
    pub imports: Vec<(String, usize)>,
    /// Included submodules (keys), in the order of the `include`.
    pub included: Vec<usize>,
    /// `(name, argument name)` of each `extension` declared, in text order.
    pub extensions: Vec<(String, Option<String>)>,
    /// Top-level extension instances written directly under the module or submodule.
    pub exts: Vec<RawInstruction>,
    /// Top-level groupings.
    pub groupings: Vec<usize>,
}

/// Copied parsed tree: all loaded modules and their statements.
#[derive(Debug, Default)]
pub(crate) struct RawTree {
    modules: HashMap<usize, RawModule>,
    nodes: HashMap<usize, RawNode>,
    /// Statements `augment`, in copy order.
    augments: Vec<usize>,
    /// Statements `uses`, in copy order.
    uses: Vec<usize>,
    /// Grouping (key) to the `uses` that designate it.
    uses_by_target: HashMap<usize, Vec<usize>>,
}

/// A node of the compiled chain, from the root to the current node.
#[derive(Debug, Clone)]
pub(crate) struct CompiledFrame {
    /// Key of the parsed statement of the compiled node (0: none).
    pub key: usize,
    /// Name of the compiled node.
    pub name: String,
    /// Implicit node (`case` shorthand): invisible in a target of `refine`.
    pub implicit: bool,
}

/// An instance coming from a `augment`, seen on the compiled schema side.
#[derive(Debug, Clone)]
pub(crate) struct CompiledExtension {
    /// Module in whose text the `augment` is written.
    pub module_write: String,
    /// Module that defines the extension.
    pub module: String,
    /// Local name of the extension.
    pub name: String,
    /// Namespace of the module that defines the extension.
    pub namespace: String,
    /// Argument.
    pub argument: Option<String>,
}

/// Maximum depth followed in the chains of `uses` and in nested instances.
const EXT_DEPTH: usize = 64;

/// Last step of a schema node identifier, without prefix: `/a:b/c:d` gives `d`.
fn last_step(target: &str) -> &str {
    let step = target.rsplit('/').next().unwrap_or(target);
    step.rsplit(':').next().unwrap_or(step)
}

impl RawTree {
    /// Adds a module or submodule.
    pub(crate) fn add_module(&mut self, key: usize, module: RawModule) {
        self.modules.insert(key, module);
    }

    /// Adds a statement.
    pub(crate) fn add_node(&mut self, key: usize, node: RawNode) {
        match node.kind {
            RawKind::Augment => self.augments.push(key),
            RawKind::Uses => self.uses.push(key),
            RawKind::Grouping | RawKind::Other => {}
        }
        self.nodes.insert(key, node);
    }

    /// Ends the copy: links each `uses` to its grouping.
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

    /// The main module and its submodules (depth-first, in the order of the `include`).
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

    /// The grouping designated by the `uses` `u`.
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
            list.iter()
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

    /// Resolves `prefix:name` written in module `module`: key of the main module that defines it,
    /// and local name. `None` if the prefix leads nowhere.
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

    /// A copied, resolved instance: defining module, local name, namespace, argument and
    /// sub-statements. `None` if the extension is not defined (which does not happen for a
    /// module that libyang accepted).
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

    /// Top-level extension instances declared directly in the module of key `key` and its submodules.
    pub(crate) fn module_extensions(&self, key: usize) -> Vec<UsageExtension> {
        let mut output = Vec::new();
        for k in self.family(key) {
            if let Some(m) = self.modules.get(&k) {
                for ext in &m.exts {
                    if let Some(usage) = self.usage(ext, 0) {
                        output.push(usage);
                    }
                }
            }
        }
        output
    }

    /// The `extension` declared by the module of key `key` then by its submodules.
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

    /// The chain of `uses` that added, at level `site`, a first-level node of the grouping
    /// `g`, from nearest to farthest. `None` if no `uses` is found.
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

    /// Is the `uses` `u` written at place `site` (parent compiled node, `None`: first level
    /// of a module)?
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

    /// The instances of the node whose compiled stack is `stack` (from root to node), in the order of the
    /// contract: those written on the node, those coming from a `uses` or a `refine`, then
    /// those coming from a `augment` (`augments`, already read on the compiled side).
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

    /// Class (b): instances written under the `uses` and the `refine` that produced the node.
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

    /// Class (c): instances coming from a `augment`, in the order of the module that contains each
    /// `augment`. The sub-statements are taken again from the parsed text when the `augment` is found.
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

    /// The parsed-text instance that matches `e`, in a `augment` of the writing module whose
    /// target ends with `node_name`; each text instance is used only once.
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
// Shape check of extension instances, on the YANG text
// ---------------------------------------------------------------------------------------------
//
// libyang already refuses many cases (undefined extension, missing argument), but with a
// message that names neither the submodule nor the whole extension, and it accepts an extra argument.
// The `InvalidExtension` check (WP301 contract, §2.4) is therefore done here, on the text of the
// modules: a statement whose keyword carries a prefix is an extension instance, wherever it is.

/// A YANG statement read from a text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Instruction {
    /// Keyword.
    pub word: String,
    /// Argument (`"a" + "b"` pieces joined), `None` if there is none.
    pub argument: Option<String>,
    /// Line of the keyword, starting at 1.
    pub line: u32,
    /// Sub-statements, in text order.
    pub children: Vec<Instruction>,
}

/// A YANG lexical token.
enum Token {
    /// Word without quotes.
    Word(String),
    /// Quoted string.
    Text(String),
    /// `;`.
    End,
    /// `{`.
    Open,
    /// `}`.
    Closed,
    /// `+` (string concatenation).
    More,
}

/// Maximum accepted nesting of a YANG text.
const NESTING_MAX: usize = 256;

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, ';' | '{' | '}' | '"' | '\'')
}

/// Splits a YANG text into tokens (comments removed). `None` if the text is malformed
/// (unclosed string or comment).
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

/// Reads a YANG text: the single top-level statement (`module` or `submodule`), with all its
/// descendants. `None` if the text does not have the shape of a YANG statement.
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

/// The YANG texts of the available modules and submodules.
pub(crate) trait TextSource {
    /// The text of the module or submodule `name`, at the requested revision, otherwise the latest.
    /// `None` if this text is not available.
    fn text(&self, name: &str, revision: Option<&str>) -> Option<String>;

    /// The YIN text (RFC 7950 §13) of the module or submodule, when the module was supplied in
    /// YIN form. Tried after [`TextSource::text`]. `None` by default.
    fn text_yin(&self, _name: &str, _revision: Option<&str>) -> Option<String> {
        None
    }
}

/// An `extension` statement: its name and what its instances must carry.
struct ExtensionDef {
    name: String,
    /// The extension has an `argument`.
    with_argument: bool,
    /// Name of the argument (`argument <name>`), empty without argument.
    argument_name: String,
    /// `yin-element true`: in YIN, the argument is a child element.
    yin_element: bool,
}

const YIN_NAMESPACE: &str = "urn:ietf:params:xml:ns:yang:yin:1";

/// Reads a YIN text (RFC 7950 §13) into the same statement tree as [`parse`]: an element of the
/// YIN namespace is a statement of that name, an element of another namespace is an extension
/// instance (`prefix:name`). The argument of a statement is its first attribute (the statements
/// whose argument is a child element, such as `description`, keep it as a child `text`); the
/// argument of an extension instance given as a child element (`yin-element true`) stays a
/// child. `None` if the text is not well-formed XML with a single root element.
pub(crate) fn parse_yin(text: &str) -> Option<Instruction> {
    use quick_xml::Reader;
    use quick_xml::events::{BytesStart, Event};

    fn open(
        e: &BytesStart<'_>,
        scopes: &mut Vec<HashMap<String, String>>,
        line: u32,
    ) -> Option<Instruction> {
        let mut declared = HashMap::new();
        let mut first_attribute: Option<String> = None;
        for attribute in e.attributes() {
            let attribute = attribute.ok()?;
            let key: &str = attribute.key.as_ref();
            let value = attribute
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()?
                .into_owned();
            if key == "xmlns" {
                declared.insert(String::new(), value);
            } else if let Some(p) = key.strip_prefix("xmlns:") {
                declared.insert(p.to_owned(), value);
            } else if first_attribute.is_none() {
                first_attribute = Some(value);
            }
        }
        scopes.push(declared);
        let name: String = e.name().as_ref().to_owned();
        let (path_prefix, local) = name.split_once(':').unwrap_or(("", name.as_str()));
        let namespace = scopes
            .iter()
            .rev()
            .find_map(|s| s.get(path_prefix))
            .map(String::as_str);
        let word = if namespace == Some(YIN_NAMESPACE) {
            local.to_owned()
        } else {
            name.clone()
        };
        Some(Instruction {
            word,
            argument: first_attribute,
            line,
            children: Vec::new(),
        })
    }

    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut reader = Reader::from_str(text);
    let mut scopes: Vec<HashMap<String, String>> = Vec::new();
    let mut stack: Vec<Instruction> = Vec::new();
    let mut root: Option<Instruction> = None;
    let line_at = |position: u64| -> u32 {
        let end = usize::try_from(position)
            .unwrap_or(text.len())
            .min(text.len());
        let count = text.as_bytes()[..end]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        u32::try_from(count).unwrap_or(u32::MAX).saturating_add(1)
    };
    loop {
        let position = reader.buffer_position();
        match reader.read_event().ok()? {
            Event::Eof => break,
            Event::DocType(_) => return None,
            Event::Start(e) => {
                let line = line_at(position);
                stack.push(open(&e, &mut scopes, line)?);
            }
            Event::Empty(e) => {
                let line = line_at(position);
                let finished = open(&e, &mut scopes, line)?;
                scopes.pop();
                attach(finished, &mut stack, &mut root)?;
            }
            Event::End(_) => {
                scopes.pop();
                let finished = stack.pop()?;
                attach(finished, &mut stack, &mut root)?;
            }
            _ => {}
        }
        if stack.len() > NESTING_MAX {
            return None;
        }
    }
    if stack.is_empty() { root } else { None }
}

/// Argument of the first sub-statement of keyword `word`.
fn argument_of<'a>(i: &'a Instruction, word: &str) -> Option<&'a str> {
    i.children
        .iter()
        .find(|c| c.word == word)
        .and_then(|c| c.argument.as_deref())
}

/// Latest revision of a module or submodule read.
fn revision_of(i: &Instruction) -> Option<String> {
    i.children
        .iter()
        .filter(|c| c.word == "revision")
        .filter_map(|c| c.argument.clone())
        .max()
}

/// `(prefix, module, revision)` of each `import`.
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

/// `(name, revision)` of each `include`.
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

/// Text reader with memory.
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
            .or_else(|| {
                self.source
                    .text_yin(name, revision)
                    .and_then(|t| parse_yin(&t))
            })
            .map(Rc::new);
        self.cache.insert(key, lu.clone());
        lu
    }

    /// The submodules of a text (depth-first, in the order of the `include`).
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

    /// The `extension` of a module (and of its submodules): `(name, one argument)`. `None` if the
    /// text of the module is not available.
    fn definitions(&mut self, name: &str, revision: Option<&str>) -> Option<Vec<ExtensionDef>> {
        let tree = self.do_load(name, revision)?;
        let mut texts = vec![Rc::clone(&tree)];
        texts.extend(self.sub_modules(&tree));
        let mut output = Vec::new();
        for t in texts {
            for c in t.children.iter().filter(|c| c.word == "extension") {
                if let Some(n) = &c.argument {
                    let argument = c.children.iter().find(|x| x.word == "argument");
                    output.push(ExtensionDef {
                        name: n.clone(),
                        with_argument: argument.is_some(),
                        argument_name: argument
                            .and_then(|a| a.argument.clone())
                            .unwrap_or_default(),
                        yin_element: argument.is_some_and(|a| {
                            a.children.iter().any(|y| {
                                y.word == "yin-element" && y.argument.as_deref() == Some("true")
                            })
                        }),
                    });
                }
            }
        }
        Some(output)
    }

    /// Checks all instances of a text (module or submodule).
    fn verify_text(
        &mut self,
        tree: &Instruction,
        principal: &str,
        revision_principal: Option<&str>,
    ) -> Option<YangError> {
        let text_name = tree.argument.clone().unwrap_or_default();
        let own_prefix: Option<String> = if tree.word == "submodule" {
            tree.children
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
        // Module whose text is missing (libyang internal module, for example): not judged.
        let definitions = self.definitions(&module, revision.as_deref())?;
        let Some(definition) = definitions.iter().find(|d| d.name == local) else {
            return Some(error(ExtensionReason::NotDefined));
        };
        // In YIN, the argument of a `yin-element true` extension is a child element.
        let argument_given = s.argument.is_some()
            || (definition.yin_element
                && s.children
                    .iter()
                    .any(|c| c.word.rsplit(':').next() == Some(definition.argument_name.as_str())));
        match (definition.with_argument, argument_given) {
            (true, false) => Some(error(ExtensionReason::MissingArgument)),
            (false, true) => Some(error(ExtensionReason::UnexpectedArgument)),
            _ => None,
        }
    }
}

/// Shape check of all extension instances of modules `roots` and of their
/// imports (`(name, revision)`), in the order of `YangContext::modules()` (name then revision),
/// then in text order (module, then submodules in the order of the `include`).
///
/// Modules whose text is not available are ignored: we only judge what we read.
/// `with_lines`: the text read is the author's (line numbers are reliable).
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

    /// In-memory texts: `(name, revision, text)`.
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
            Some(other) => panic!("other error: {other:?}"),
            None => None,
        }
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn parse_reads_comments_strings_and_concatenation() {
        let t = "// comment\nmodule m { /* block\n on two lines */\n  a \"x\" + 'y' + z;\n  b \"l1\\nl2 \\\"q\\\" \\\\\";\n  c { d; }\n}\n";
        let m = parse(t).expect("readable text");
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
        // A fake comment inside a string cuts nothing.
        let u = parse("module m { a \"http://x\"; }").expect("readable");
        assert_eq!(u.children[0].argument, Some("http://x".to_owned()));
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn parse_rejects_malformed_texts() {
        let too_deep = format!("{}{}", "a {".repeat(300), "}".repeat(300));
        for t in [
            "module m { a \"not closed; }",
            "module m { /* not closed }",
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
            assert!(parse(t).is_none(), "should be refused: {t:?}");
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
        for (body, written, reason) in faults {
            let m = module_text("m", body);
            let (module, extension, r, line) =
                error_of(&[("d", DEF), ("m", &m)], &["m"]).expect("an error");
            assert_eq!(module, "m", "{body}");
            assert_eq!(extension, written, "{body}");
            assert_eq!(r, reason, "{body}");
            assert_eq!(line, Some(5), "{body}");
        }
        // No fault: well-formed extensions, including a local extension.
        let ok = module_text(
            "m",
            "extension loc { argument x; }\ncontainer c { p:avec \"1\"; p:sans; own:loc \"2\"; }",
        );
        assert!(error_of(&[("d", DEF), ("m", &ok)], &["m"]).is_none());
        // A module without extension or import has nothing to check.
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
        // The imported module has no text (libyang internal module, for example): not judged.
        let m = module_text("m", "container c { p:quelconque \"x\"; }");
        assert!(error_of(&[("m", &m)], &["m"]).is_none());
        // Missing root, or text that is not a module: ignored.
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
        // The submodule does not have the import of its parent: `p` is unknown to it.
        let sub =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { p:avec \"1\"; }\n}\n";
        let (module, extension, reason, line) =
            error_of(&[("d", DEF), ("par", parent), ("sub", sub)], &["par"]).expect("an error");
        assert_eq!((module.as_str(), extension.as_str()), ("sub", "p:avec"));
        assert_eq!(reason, ExtensionReason::NotDefined);
        assert_eq!(line, Some(3));
        // The prefix of `belongs-to` designates the parent module, which declares the extension.
        let parent_ok = "module par {\n namespace \"urn:par\";\n prefix par;\n include sub;\n extension e { argument a; }\n}\n";
        let sub_ok =
            "submodule sub {\n belongs-to par { prefix par; }\n container y { par:e; }\n}\n";
        let (module, _, reason, _) =
            error_of(&[("par", parent_ok), ("sub", sub_ok)], &["par"]).expect("an error");
        assert_eq!(module, "sub");
        assert_eq!(reason, ExtensionReason::MissingArgument);
        // Two faulty modules: the first by name, whatever the order of the roots.
        let b = module_text("b", "container c { p:sans \"x\"; }");
        let a = module_text("a", "container c { p:avec; }");
        for roots in [["b", "a"], ["a", "b"]] {
            let (module, _, reason, _) =
                error_of(&[("d", DEF), ("b", &b), ("a", &a)], &roots).expect("an error");
            assert_eq!(module, "a");
            assert_eq!(reason, ExtensionReason::MissingArgument);
        }
    }

    /// A hand-parsed tree: module `m` (key 1) that imports `d` (key 2, extension `e`).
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
        // Three levels of nested instances, one ordinary statement, one unknown instance.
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
                    ext("description", Some("text"), Vec::new()),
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
            [("description".to_owned(), Some("text".to_owned()))]
        );
        let niveau2 = &u[0].sub_instructions()[0];
        assert_eq!(niveau2.argument(), Some("a2"));
        let niveau3 = &niveau2.sub_instructions()[0];
        assert_eq!(niveau3.argument(), Some("a3"));
        assert_eq!(niveau3.sub_instructions()[0].name(), "f");
        assert_eq!(niveau3.sub_instructions()[0].argument(), None);
        // A node without a parsed statement, or an empty stack, has no instance.
        assert!(tree.node_extensions(&[frame(99, "x")], "m", &[]).is_empty());
        assert!(tree.node_extensions(&[], "m", &[]).is_empty());
        // Definitions: in text order; unknown module: none.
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
        // augment "/m:r/c" { d:f; } writes into module m.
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
        // The sub-statements of the `augment` come from the parsed text.
        assert_eq!(on_c[1].sub_instructions().len(), 1);
        // The `refine` only touches `x`, the `uses` only the first-level node.
        let on_x = tree.node_extensions(&stack_x, "m", &[]);
        let names: Vec<_> = on_x.iter().map(|e| e.argument()).collect();
        assert_eq!(names, [Some("du-refine")]);
        // A `augment` that is not found in the text keeps its compiled fields.
        let other = CompiledExtension {
            argument: Some("v".to_owned()),
            ..augment
        };
        let only = tree.node_extensions(&[frame(99, "zz")], "m", &[other]);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].argument(), Some("v"));
        assert!(only[0].sub_instructions().is_empty());
        // An abbreviated (implicit) `case` between the site and the node changes nothing.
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
        // `uses` written at the first level of the module: it only applies to the nodes of this module.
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
        assert!(tree.node_extensions(&first_level, "autre", &[]).is_empty());
    }

    // exigence: RFC7950-6.3.1-MUST-1
    #[test]
    fn last_step_ignores_prefixes_and_path() {
        assert_eq!(last_step("/a:b/c:d"), "d");
        assert_eq!(last_step("d"), "d");
        assert_eq!(last_step("a/b"), "b");
        assert_eq!(last_step(""), "");
    }

    /// Context compiled from texts (module `d` of the extensions + body of module `m`).
    fn context(body: &str) -> crate::context::YangContext {
        let m = module_text("m", body);
        ContextBuilder::new()
            .add_module_text(DEF, FormatSource::Yang)
            .and_then(|b| b.add_module_text(&m, FormatSource::Yang))
            .and_then(ContextBuilder::compile)
            .expect("valid modules")
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn node_and_module_without_extension() {
        let c = context("container c { leaf f { type string; } }");
        let n = c.node("/m:c").expect("node");
        assert!(n.extensions().is_empty());
        assert!(n.extension("d", "avec").is_none());
        assert_eq!(n.service_point(), None);
        assert!(c.service_points().is_empty());
        assert!(c.nodes_with_extension("d", "avec").is_empty());
        // `m` declares no extension; `d` declares two, in text order.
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
            .expect("node")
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
