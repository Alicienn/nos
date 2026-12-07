//! Service points: for each point of the YANG model (`ncs:servicepoint`), a single implementation,
//! template alone or Rust callback (contract of WP302, body of WP319).
//!
//! No Python in J3. A single implementation per point, whatever its nature
//! (`NSO-TEMPLATE-STRUCTURE-14`).
//!
//! # J6 (contract of WP601, body of WP616): external callback
//!
//! A service point may also be served by **external** code (the
//! Python, in a separate process, via the bridge of `nos-compat`). This module
//! defines only the types and the trait [`ExternalServiceCallback`]; `nos-compat` implements it (`PythonBridge::callback_for`),
//! `nos-services` never depends on `nos-compat`. The trait is used in `Arc<dyn ...>`: its methods
//! return boxed futures ([`FutureCallback`]), without async-trait macros.
//!
//! **Contract choice: the [`Implementation`] enum does not change.** The J3 cycle (`cycle.rs`)
//! filters it with an exhaustive `match` and is computed synchronously; adding a
//! variant would break the compilation of files that are not part of this WP.
//! [`ServicePointRegistry::record_external_callback`] therefore registers, in the J3 table, a `Implementation::Callback` that contains a [`ExternalCallbackAdapter`]
//! (synchronous callback that waits for the external future on the current
//! tokio runtime). The question is raised in the WP601 proposal.
//!
//! Any write from the callback goes through [`ServiceTransactionAccess`]: it is a **write buffer** for the
//! call, discarded on error or timeout, which becomes the service memory on success.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::errors::{PositionTemplate, ServiceError, TemplateError, UNKNOWN_TEMPLATE_KNOWN_MAX};
use crate::template::OperationTemplate;
use crate::template::evaluation::DeviceEffect;
use crate::template::evaluation::{Effects, SchemasProvider, TemplateContext};
use crate::template::{CallbackType, Template};
use nos_data::errors::DataError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;

/// Rust callback of a service point (equivalent of NSO's `create`, `NSO-SERVICE-MAPPING-06`,
/// `-07`). It receives the context (data, instance, schemas, configs) and returns the effects; it must
/// **neither** write anywhere **nor** depend on the time or on chance (determinism,
/// `NSO-SERVICE-FASTMAP-03`). An error is returned by `ServiceError::CallbackFailed`.
///
/// ```no_run
/// use nos_services::servicepoint::ServiceCallback;
/// use nos_services::template::evaluation::{TemplateContext, Effects};
/// use nos_services::errors::ServiceError;
///
/// struct Empty;
/// impl ServiceCallback for Empty {
///     fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
///         Ok(Effects::new(Vec::new()))
///     }
/// }
/// ```
pub trait ServiceCallback: Send + Sync {
    /// Computes the effects of the instance of the context.
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError>;

    /// XPath paths (texts) of the data the callback reads. Default: `["/"]`, that is "everything"
    /// (recalculation is then conservative).
    fn dependencies(&self) -> Vec<String> {
        vec!["/".to_owned()]
    }

    /// Called by `CycleServices::apply` once the plan of an instance has been applied
    /// (`removed == false`: created or modified; `true`: deleted). `compute` is a dry run and may
    /// be called many times (preview, retries): state a callback wants to keep with the
    /// instance must only become definitive here. Default: nothing.
    fn instance_committed(&self, instance: &crate::memory::IdInstance, removed: bool) {
        let _ = (instance, removed);
    }

    /// Variant of [`Self::instance_committed`] carrying the exact properties captured in the
    /// committed [`crate::cycle::PlanService`] so concurrent dry-runs cannot clobber them.
    fn instance_committed_with_properties(
        &self,
        instance: &crate::memory::IdInstance,
        removed: bool,
        plan_properties: Option<Option<&Properties>>,
    ) {
        let _ = plan_properties;
        self.instance_committed(instance, removed);
    }
}

/// Implementation of a service point.
///
/// ```
/// use std::sync::Arc;
/// use nos_services::servicepoint::Implementation;
///
/// # fn example(t: Arc<nos_services::template::Template>) {
/// let i = Implementation::OnlyTemplate(t);
/// assert!(matches!(i, Implementation::OnlyTemplate(_)));
/// # }
/// ```
#[derive(Clone)]
pub enum Implementation {
    /// Service without code: the template alone (`NSO-SERVICE-MODEL-08`).
    OnlyTemplate(Arc<Template>),
    /// Rust callback.
    Callback(Arc<dyn ServiceCallback>),
}

impl fmt::Debug for Implementation {
    /// Nature only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Implementation::OnlyTemplate(t) => write!(f, "TemplateSeul({})", t.name()),
            Implementation::Callback(_) => f.write_str("Callback"),
        }
    }
}

/// Escapes `\` and `:` in a package prefix for NSO `<package>:<path>` template names.
fn escape_package_prefix(package: &str) -> String {
    package.replace('\\', "\\\\").replace(':', "\\:")
}

/// Splits an NSO `<package>:<path>` template name at the first unescaped `:`.
fn split_package_qualified(requested: &str) -> Option<(String, &str)> {
    let mut package = String::new();
    let mut escaped = false;
    for (index, ch) in requested.char_indices() {
        if escaped {
            package.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == ':' {
            return Some((package, &requested[index + 1..]));
        }
        package.push(ch);
    }
    None
}

/// Catalog of templates available to `Template.apply` inside callbacks.
///
/// Follows NSO naming rules (`NSO-TEMPLATE-STRUCTURE-05`):
/// - A template registered for a package is addressable by its relative path without `.xml`
///   when only one package defines that path, and always addressable as `<package>:<path>`.
/// - When multiple packages define the same relative path, the unqualified name is ambiguous
///   and callers must use `<package>:<path>`.
#[derive(Default, Clone)]
pub(crate) struct TemplateCatalog {
    /// Templates registered without a package owner (`record_template`, `record_named_template`).
    standalone: BTreeMap<String, Arc<Template>>,
    /// Templates registered with a package owner: `(package_name, relative_name) -> template`.
    by_package: BTreeMap<(String, String), Arc<Template>>,
    /// Secondary index from relative template name to the set of packages defining it.
    by_relative: BTreeMap<String, BTreeSet<String>>,
}

impl TemplateCatalog {
    pub(crate) fn insert_standalone(&mut self, template: Arc<Template>) {
        self.standalone.insert(template.name().to_owned(), template);
    }

    pub(crate) fn insert_package(&mut self, package: &str, template: Arc<Template>) {
        let relative = template.name().to_owned();
        self.by_package
            .insert((package.to_owned(), relative.clone()), template);
        self.by_relative
            .entry(relative)
            .or_default()
            .insert(package.to_owned());
    }

    pub(crate) fn remove_package(&mut self, package: &str) {
        let mut emptied = Vec::new();
        self.by_package.retain(|(pkg, rel), _| {
            if pkg == package {
                if let Some(pkgs) = self.by_relative.get_mut(rel) {
                    pkgs.remove(package);
                    if pkgs.is_empty() {
                        emptied.push(rel.clone());
                    }
                }
                false
            } else {
                true
            }
        });
        for rel in emptied {
            self.by_relative.remove(&rel);
        }
    }

    pub(crate) fn resolve(&self, requested: &str) -> Option<Arc<Template>> {
        if let Some((package, relative)) = split_package_qualified(requested) {
            if let Some(found) = self.by_package.get(&(package, relative.to_owned())) {
                return Some(Arc::clone(found));
            }
            return self.standalone.get(requested).cloned();
        }
        if let Some(packages) = self.by_relative.get(requested) {
            if packages.len() == 1
                && let Some(package) = packages.iter().next()
            {
                return self
                    .by_package
                    .get(&(package.clone(), requested.to_owned()))
                    .cloned();
            }
            return None;
        }
        self.standalone.get(requested).cloned()
    }

    pub(crate) fn canonical_map(&self) -> BTreeMap<String, Arc<Template>> {
        let mut out = BTreeMap::new();
        for (relative, packages) in &self.by_relative {
            if packages.len() == 1
                && let Some(package) = packages.iter().next()
                && let Some(template) = self.by_package.get(&(package.clone(), relative.clone()))
            {
                out.insert(relative.clone(), Arc::clone(template));
            } else {
                for package in packages {
                    if let Some(template) =
                        self.by_package.get(&(package.clone(), relative.clone()))
                    {
                        let qualified = format!("{}:{relative}", escape_package_prefix(package));
                        out.insert(qualified, Arc::clone(template));
                    }
                }
            }
        }
        for (name, template) in &self.standalone {
            out.entry(name.clone())
                .or_insert_with(|| Arc::clone(template));
        }
        out
    }

    pub(crate) fn known_names_for(&self, requested: &str) -> Vec<String> {
        if let Some((package, _)) = split_package_qualified(requested) {
            let prefix = escape_package_prefix(&package);
            let mut scoped = Vec::new();
            for ((pkg, rel), _) in self.by_package.range((package.clone(), String::new())..) {
                if pkg != &package {
                    break;
                }
                scoped.push(format!("{prefix}:{rel}"));
                if scoped.len() > UNKNOWN_TEMPLATE_KNOWN_MAX {
                    return Vec::new();
                }
            }
            if !scoped.is_empty() {
                return scoped;
            }
        } else if let Some(packages) = self.by_relative.get(requested)
            && packages.len() > 1
        {
            if packages.len() > UNKNOWN_TEMPLATE_KNOWN_MAX {
                return Vec::new();
            }
            return packages
                .iter()
                .map(|package| format!("{}:{requested}", escape_package_prefix(package)))
                .collect();
        }
        let mut names = BTreeSet::new();
        for (relative, packages) in &self.by_relative {
            if packages.len() == 1 {
                names.insert(relative.clone());
            } else {
                for package in packages {
                    names.insert(format!("{}:{relative}", escape_package_prefix(package)));
                }
            }
            if names.len() > UNKNOWN_TEMPLATE_KNOWN_MAX {
                return Vec::new();
            }
        }
        for name in self.standalone.keys() {
            if !self.by_relative.contains_key(name) {
                names.insert(name.clone());
                if names.len() > UNKNOWN_TEMPLATE_KNOWN_MAX {
                    return Vec::new();
                }
            }
        }
        names.into_iter().collect()
    }
}

/// Registry of service points, shared (`Arc`) between threads: all accesses take `&self`.
///
/// ```
/// use nos_services::servicepoint::ServicePointRegistry;
///
/// let _r = ServicePointRegistry::new();
/// ```
#[derive(Default)]
pub struct ServicePointRegistry {
    points: RwLock<BTreeMap<String, Implementation>>,
    /// J6: external callbacks, per point (the same points are also in `points`, in the form
    /// of an adapter).
    external_items: RwLock<BTreeMap<String, Arc<dyn ExternalServiceCallback>>>,
    templates: Arc<RwLock<TemplateCatalog>>,
    /// Where the adapters read the properties kept with the instances after a restart.
    properties_source: SharedPropertiesSource,
}

/// Where the opaque properties of an instance are read back from (the store, in the server).
pub trait PropertiesSource: Send + Sync {
    /// The properties kept for the instance (its canonical path), if any.
    fn load(&self, instance: &str) -> Option<Properties>;
}

type SharedPropertiesSource = Arc<RwLock<Option<Arc<dyn PropertiesSource>>>>;

/// Text form of the properties kept in an annex: count, then (key, value) as length-prefixed UTF-8.
pub fn encode_properties(properties: &Properties) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        &u32::try_from(properties.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    for (key, value) in properties {
        for text in [key, value] {
            out.extend_from_slice(&u32::try_from(text.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(text.as_bytes());
        }
    }
    out
}

/// Reads [`encode_properties`] back; `None` if the bytes are not a valid encoding.
pub fn decode_properties(bytes: &[u8]) -> Option<Properties> {
    fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (head, tail) = bytes.split_at_checked(n)?;
        *bytes = tail;
        Some(head)
    }
    fn number(bytes: &mut &[u8]) -> Option<usize> {
        let raw: [u8; 4] = take(bytes, 4)?.try_into().ok()?;
        usize::try_from(u32::from_be_bytes(raw)).ok()
    }
    fn text(bytes: &mut &[u8]) -> Option<String> {
        let n = number(bytes)?;
        String::from_utf8(take(bytes, n)?.to_vec()).ok()
    }
    let mut rest = bytes;
    let count = number(&mut rest)?;
    if count > PROPERTIES_MAX {
        return None;
    }
    let mut properties = Vec::with_capacity(count);
    for _ in 0..count {
        let key = text(&mut rest)?;
        properties.push((key, text(&mut rest)?));
    }
    rest.is_empty().then_some(properties)
}

impl ServicePointRegistry {
    /// Sets where the external callbacks' properties are read back after a restart.
    pub fn set_properties_source(&self, source: Arc<dyn PropertiesSource>) {
        *self
            .properties_source
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(source);
    }
}

impl fmt::Debug for ServicePointRegistry {
    /// The names of the points only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistreServicePoint")
            .field("points", &self.points())
            .field(
                "external",
                &self
                    .external_items
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

impl ServicePointRegistry {
    /// Empty registry. Written function.
    pub fn new() -> ServicePointRegistry {
        ServicePointRegistry::default()
    }

    /// Registers the implementation of a point, **atomically**: if two threads compete for a point,
    /// exactly one succeeds. A poisoned lock is taken over, never a panic.
    ///
    /// # Errors
    ///
    /// In order: `UnknownServicePoint { point: "" }` (empty name), `ServicePointAlreadyRecorded`
    /// (point already taken, **whatever** the nature of the two implementations; the first remains).
    ///
    /// ```no_run
    /// # use nos_services::servicepoint::*;
    /// # fn example(r: &ServicePointRegistry, i: Implementation) -> Result<(), nos_services::errors::ServiceError> {
    /// r.record("vpn-p1", i)?;
    /// # Ok(()) }
    /// ```
    pub fn record(&self, point: &str, implementation: Implementation) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }

        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        points.insert(point.to_owned(), implementation);
        Ok(())
    }

    /// The implementation of a point. Error: `UnknownServicePoint`.
    ///
    /// ```no_run
    /// # fn example(r: &nos_services::servicepoint::ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// let _i = r.obtain("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, point: &str) -> Result<Implementation, ServiceError> {
        self.points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
            .ok_or_else(|| ServiceError::UnknownServicePoint {
                point: point.to_owned(),
            })
    }

    /// Tells the callbacks that the plan of `instance` was applied (`removed`: it was deleted).
    /// A creation or modification only reaches the callback of its `point`; a deletion has no
    /// point at hand, so every callback is told (each one only forgets what it kept for that
    /// exact instance).
    pub fn notify_committed(
        &self,
        point: Option<&str>,
        instance: &crate::memory::IdInstance,
        removed: bool,
    ) {
        self.notify_committed_with_properties(point, instance, removed, None);
    }

    pub(crate) fn notify_committed_with_properties(
        &self,
        point: Option<&str>,
        instance: &crate::memory::IdInstance,
        removed: bool,
        plan_properties: Option<Option<&Properties>>,
    ) {
        let callbacks: Vec<Arc<dyn ServiceCallback>> = self
            .points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(name, _)| point.is_none_or(|wanted| wanted == name.as_str()))
            .filter_map(|(_, implementation)| match implementation {
                Implementation::Callback(callback) => Some(Arc::clone(callback)),
                Implementation::OnlyTemplate(_) => None,
            })
            .collect();
        for callback in callbacks {
            callback.instance_committed_with_properties(instance, removed, plan_properties);
        }
    }

    /// The registered points, sorted.
    ///
    /// ```no_run
    /// # fn example(r: &nos_services::servicepoint::ServicePointRegistry) {
    /// let _p = r.points();
    /// # }
    /// ```
    pub fn points(&self) -> Vec<String> {
        self.points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Registers a template that carries the attribute `servicepoint` and returns the name of the point. Errors,
    /// in order: `Template(InvalidRoot)` (no `servicepoint` attribute, or empty attribute),
    /// `Template(InstructionNotSupported { name: "cbtype" })` (callback type other than `create`),
    /// `ServicePointAlreadyRecorded`. Nothing is registered in case of error.
    ///
    /// ```no_run
    /// # fn example(r: &nos_services::servicepoint::ServicePointRegistry, t: nos_services::template::Template) -> Result<(), nos_services::errors::ServiceError> {
    /// let point = r.record_template(t)?;
    /// println!("{point}");
    /// # Ok(()) }
    /// ```
    pub fn record_template(&self, template: Template) -> Result<String, ServiceError> {
        self.record_template_inner(None, template)
    }

    /// Registers a service-point template belonging to `package`: registers the service point
    /// (same validation as [`Self::record_template`]) and indexes the template under `package`
    /// so `Template.apply` resolves both its relative path (when unambiguous) and `<package>:<name>`.
    pub fn record_template_for_package(
        &self,
        package: &str,
        template: Template,
    ) -> Result<String, ServiceError> {
        self.record_template_inner(Some(package), template)
    }

    fn record_template_inner(
        &self,
        package: Option<&str>,
        template: Template,
    ) -> Result<String, ServiceError> {
        let Some(point) = template.servicepoint().filter(|point| !point.is_empty()) else {
            let position = match template.root() {
                crate::template::NodeTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::new_value(template.name(), 1, 1),
            };
            return Err(ServiceError::Template(Box::new(
                TemplateError::InvalidRoot { position },
            )));
        };
        let point = point.to_owned();
        if template.callback_type() != CallbackType::Create {
            let position = match template.root() {
                crate::template::NodeTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::new_value(template.name(), 1, 1),
            };
            return Err(ServiceError::Template(Box::new(
                TemplateError::InstructionNotSupported {
                    position,
                    name: "cbtype".to_owned(),
                },
            )));
        }
        let template = Arc::new(template);
        self.record(&point, Implementation::OnlyTemplate(Arc::clone(&template)))?;
        let mut catalog = self
            .templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match package {
            Some(pkg) => catalog.insert_package(pkg, template),
            None => catalog.insert_standalone(template),
        }
        Ok(point)
    }

    /// Registers a named template (with or without `servicepoint` attribute) so callbacks can
    /// apply it via `Template.apply`.
    pub fn record_named_template(&self, template: Arc<Template>) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert_standalone(template);
    }

    /// Registers a named template belonging to `package` so callbacks can apply it by its
    /// relative path (when unambiguous across packages) or as `<package>:<name>`.
    pub fn record_package_template(&self, package: &str, template: Arc<Template>) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert_package(package, template);
    }

    /// Removes all templates previously registered for `package`.
    pub fn remove_package_templates(&self, package: &str) {
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove_package(package);
    }

    /// Canonical names of templates registered in the catalog.
    pub fn known_template_names(&self) -> Vec<String> {
        self.templates
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .canonical_map()
            .into_keys()
            .collect()
    }

    /// Builds an empty registry sharing the template catalog and properties source of `other`.
    pub(crate) fn with_shared_state_from(other: &Self) -> Self {
        Self {
            points: RwLock::new(BTreeMap::new()),
            external_items: RwLock::new(BTreeMap::new()),
            templates: Arc::clone(&other.templates),
            properties_source: Arc::clone(&other.properties_source),
        }
    }
}

impl ServicePointRegistry {
    /// **J6.** Registers an external callback for a point, **atomically** and in the same table as
    /// J3 (in the form of a [`ExternalCallbackAdapter`]): a second registration of the same point,
    /// whatever the nature of the first (template, Rust callback or external), is refused and the
    /// first remains in service (case R17 of WP616T).
    ///
    /// # Errors
    ///
    /// In order: `UnknownServicePoint { point: "" }` (empty name), `ServicePointAlreadyRecorded`.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn example(r: &ServicePointRegistry, callback: Arc<dyn ExternalServiceCallback>) -> Result<(), nos_services::errors::ServiceError> {
    /// r.record_external_callback("vpn-p1", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn record_external_callback(
        &self,
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
    ) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        let adapter: Arc<dyn ServiceCallback> = Arc::new(ExternalCallbackAdapter::with_templates(
            point,
            Arc::clone(&callback),
            Arc::clone(&self.templates),
            Arc::clone(&self.properties_source),
        ));
        points.insert(point.to_owned(), Implementation::Callback(adapter));
        self.external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(point.to_owned(), callback);
        Ok(())
    }

    /// **J6.** Removes the external callback of a point (package reload). A call **in flight** keeps the
    /// old callback (it holds a `Arc`); the following ones see the new one, registered afterwards.
    /// Never a mixed state (case R18).
    ///
    /// # Errors
    ///
    /// `UnknownServicePoint` if the point has no external callback (a template or a Rust callback
    /// is **not** removed by this method).
    ///
    /// ```no_run
    /// # fn example(r: &nos_services::servicepoint::ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// r.remove_external_callback("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn remove_external_callback(&self, point: &str) -> Result<(), ServiceError> {
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut external_items = self
            .external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if external_items.remove(point).is_none() {
            return Err(ServiceError::UnknownServicePoint {
                point: point.to_owned(),
            });
        }
        points.remove(point);
        Ok(())
    }

    /// **J6.** Replaces the external callback of a point **atomically** (package reload): under
    /// **a single** write lock, the J3 table and the external callbacks table move from the
    /// old callback to the new one; no reader sees a point without a callback (no gap, no "remove then register")
    /// nor a mixed state. A call in flight keeps the old `Arc`; the
    /// next one sees the new one (case R18). If the point does not yet have an external callback and has no
    /// other implementation, the method registers it (as `record_external_callback` does).
    ///
    /// # Errors
    ///
    /// `UnknownServicePoint { point: "" }` (empty name); `ServicePointAlreadyRecorded` if the point is served
    /// by a template or a Rust callback (not external): nothing changes.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn example(r: &ServicePointRegistry, callback: Arc<dyn ExternalServiceCallback>) -> Result<(), nos_services::errors::ServiceError> {
    /// r.replace_external_callback("vpn-p1", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn replace_external_callback(
        &self,
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
    ) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut external_items = self
            .external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) && !external_items.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        let adapter: Arc<dyn ServiceCallback> = Arc::new(ExternalCallbackAdapter::with_templates(
            point,
            Arc::clone(&callback),
            Arc::clone(&self.templates),
            Arc::clone(&self.properties_source),
        ));
        points.insert(point.to_owned(), Implementation::Callback(adapter));
        external_items.insert(point.to_owned(), callback);
        Ok(())
    }

    /// **J6.** The external callback of a point, if there is one.
    ///
    /// ```no_run
    /// # fn example(r: &nos_services::servicepoint::ServicePointRegistry) {
    /// let _rappel = r.obtain_external_callback("vpn-p1");
    /// # }
    /// ```
    pub fn obtain_external_callback(
        &self,
        point: &str,
    ) -> Option<Arc<dyn ExternalServiceCallback>> {
        self.external_items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
    }
}

/// Boxed future returned by the methods of the J6 traits: the trait remains usable in `Arc<dyn ...>`.
///
/// ```
/// use nos_services::servicepoint::FutureCallback;
///
/// fn ready() -> FutureCallback<'static, u8> {
///     Box::pin(async { 1 })
/// }
/// # let _ = ready();
/// ```
pub type FutureCallback<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Maximum size of a path received from the bridge, in bytes: 4,096.
pub const PATH_LENGTH_MAX: usize = 4096;
/// Maximum size of a leaf value received from the bridge, in bytes: 1 MiB.
pub const VALUE_LENGTH_MAX: usize = 1_048_576;
/// Maximum size of a batch of keys of `list_keys`: 1,000 entries.
pub const KEY_BATCH_MAX: u32 = 1000;
/// Maximum number of opaque properties (`proplist`) of an instance: 1,024.
pub const PROPERTIES_MAX: usize = 1024;

/// Opaque properties of an instance (`proplist` of NSO: list of string pairs,
/// `NSO-PYAPI-CBCREATE-02`, `NSO-SERVICE-MAPPING-12`). M7 stores them with the instance and returns them to the
/// `create` that follows, without interpreting them.
pub type Properties = Vec<(String, String)>;

/// A batch of list keys (`list_keys`).
///
/// ```
/// use nos_services::servicepoint::KeyBatch;
///
/// let batch = KeyBatch { keys: vec![vec!["a".to_owned()]], resumption: None };
/// assert_eq!(batch.keys.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyBatch {
    /// The keys of the batch, in list order; one entry per element, one value per key.
    pub keys: Vec<Vec<String>>,
    /// Key to pass as `since` for the next batch; `None`: end of the list.
    pub resumption: Option<Vec<String>>,
}

/// Kind of a schema node, for `Schema`.
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::NodeKind::Leaf,
///     nos_services::servicepoint::NodeKind::List
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// Container (with or without presence: see `NodeDescription::presence`).
    Container,
    /// List (with keys).
    List,
    /// Leaf.
    Leaf,
    /// Leaf-list.
    LeafList,
    /// Any other node (choice, case, action, notification).
    Other,
}

/// Description of a schema node (what `maagic` reads from the schema).
///
/// ```
/// use nos_services::servicepoint::{NodeDescription, NodeKind};
///
/// let d = NodeDescription {
///     name: "vpn".to_owned(),
///     namespace: "urn:example".to_owned(),
///     kind: NodeKind::List,
///     type_yang: None,
///     keys: vec!["name".to_owned()],
///     children: Vec::new(),
///     presence: false,
///     config: true,
/// };
/// assert_eq!(d.keys.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDescription {
    /// Name of the node.
    pub name: String,
    /// Namespace of the module of the node.
    pub namespace: String,
    /// Kind of the node.
    pub kind: NodeKind,
    /// YANG type of the leaf (`string`, `uint16`...), `None` for the other nodes.
    pub type_yang: Option<String>,
    /// Names of the keys, for a list.
    pub keys: Vec<String>,
    /// Names of the children (at most 10,000), for a container or a list.
    pub children: Vec<String>,
    /// Presence container.
    pub presence: bool,
    /// `true`: configuration data; `false`: state data (`config false`).
    pub config: bool,
}

/// Flag for [`TemplateParameters::flags`]: apply template effects directly to device configs
/// without recording them in FASTMAP service memory (out-of-memory / unshared write).
pub const TEMPLATE_FLAG_UNSHARED: u32 = 1 << 0;
/// Flag for [`TemplateParameters::flags`]: suppress template evaluation errors.
pub const TEMPLATE_FLAG_SUPPRESS_ERRORS: u32 = 1 << 1;

/// Request to apply a template from a callback (`Template.apply`, `NSO-PYAPI-TEMPLATE-02`).
///
/// `Debug` written by hand: never the values of the variables.
///
/// ```
/// use nos_services::servicepoint::TemplateParameters;
///
/// let p = TemplateParameters {
///     name: "pe".to_owned(),
///     variables: vec![("PE".to_owned(), "'pe0'".to_owned())],
///     context_path: None,
///     flags: 0,
/// };
/// assert_eq!(p.variables.len(), 1);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct TemplateParameters {
    /// Template name (name resolved by the loader, as `resolve_template_names`).
    pub name: String,
    /// Variables: (name, **XPath literal already formatted** by the Python client).
    pub variables: Vec<(String, String)>,
    /// Path of the context node; `None`: the service node.
    pub context_path: Option<String>,
    /// Integer flags accepted by the project `Template.apply` compatibility API.
    pub flags: u32,
}

impl fmt::Debug for TemplateParameters {
    /// Name and count of variables: never the values (`BRIEF-SEC-5`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParametresTemplate")
            .field("name", &self.name)
            .field("variables", &self.variables.len())
            .field("flags", &self.flags)
            .finish()
    }
}

/// What the VM can do **within the service transaction** during a callback.
/// Paths are key paths in text (`/ncs:devices/device{pe0}/config/...`); values are canonical YANG text. The
/// bridge (`nos-compat`) relays each RPC from the VM to these methods; the trait is
/// implemented by the M7 lifecycle (WP616) and **never** by `nos-compat`.
///
/// Guarantees (WP616 body): every write goes to the call's **write
/// buffer**; nothing is visible outside the buffer before the callback
/// succeeds; each method checks lengths ([`PATH_LENGTH_MAX`], [`VALUE_LENGTH_MAX`], [`KEY_BATCH_MAX`]) before any work.
/// Errors are those of `ServiceError` (`Data` for a rejected path or value).
///
/// ```no_run
/// use nos_services::servicepoint::ServiceTransactionAccess;
///
/// # async fn example(access: &dyn ServiceTransactionAccess) -> Result<(), nos_services::errors::ServiceError> {
/// access.write("/ncs:devices/device{pe0}/config/ex:mtu", "1500").await?;
/// let _existe = access.exists("/ncs:devices/device{pe0}").await?;
/// # Ok(()) }
/// ```
pub trait ServiceTransactionAccess: Send + Sync {
    /// Value of a leaf; `None` if it does not exist (`maagic` returns `None`).
    fn read<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>>;

    /// Writes a leaf (`set_elem`); the value is checked against the schema type.
    fn write<'a>(
        &'a self,
        path: &'a str,
        value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Creates a list entry or a presence container (`create`).
    fn create<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Deletes a node (`delete`).
    fn delete<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Does the node exist (`exists`)?
    fn exists<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>>;

    /// Keys of a list in batches: starting after `since` (excluded; `None`: start), at most
    /// `batch_size` entries (capped at [`KEY_BATCH_MAX`]).
    fn list_keys<'a>(
        &'a self,
        path: &'a str,
        since: Option<&'a [String]>,
        batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>>;

    /// Schema of a node.
    fn schema<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>>;

    /// Maps YANG module prefixes (e.g. `ncs`) to their module names (`tailf-ncs`) for the schema
    /// visible at `path`. Default: empty map.
    fn schema_prefixes<'a>(
        &'a self,
        _path: &'a str,
    ) -> FutureCallback<'a, Result<BTreeMap<String, String>, ServiceError>> {
        Box::pin(async { Ok(BTreeMap::new()) })
    }

    /// Applies a template (M7) in the write buffer, with the auxiliary data already written.
    fn apply_template<'a>(
        &'a self,
        parameters: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Validates the buffer's writes against the schema (`validate`); returns the warnings.
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>>;

    /// Allocates (or returns idempotently) an integer from `pool` within the current FASTMAP
    /// transaction overlay.
    fn allocate_id<'a>(
        &'a self,
        _pool: &'a str,
        _key: &'a str,
        _requested: Option<u64>,
    ) -> FutureCallback<'a, Result<u64, ServiceError>> {
        Box::pin(async {
            Err(ServiceError::ResourceManager(Box::new(
                crate::resource_manager::ResourceManagerError::Unavailable {
                    reason: "resource manager overlay not attached to transaction".to_owned(),
                },
            )))
        })
    }

    /// Reads an existing integer allocation from `pool` (`Ok(None)` when unallocated).
    fn read_id_allocation<'a>(
        &'a self,
        _pool: &'a str,
        _key: &'a str,
    ) -> FutureCallback<'a, Result<Option<u64>, ServiceError>> {
        Box::pin(async {
            Err(ServiceError::ResourceManager(Box::new(
                crate::resource_manager::ResourceManagerError::Unavailable {
                    reason: "resource manager overlay not attached to transaction".to_owned(),
                },
            )))
        })
    }

    /// Allocates (or returns idempotently) a CIDR prefix of length `prefix_len` from `pool` within
    /// the current FASTMAP transaction overlay.
    fn allocate_ip<'a>(
        &'a self,
        _pool: &'a str,
        _key: &'a str,
        _prefix_len: u8,
        _requested: Option<&'a str>,
    ) -> FutureCallback<'a, Result<String, ServiceError>> {
        Box::pin(async {
            Err(ServiceError::ResourceManager(Box::new(
                crate::resource_manager::ResourceManagerError::Unavailable {
                    reason: "resource manager overlay not attached to transaction".to_owned(),
                },
            )))
        })
    }

    /// Reads an existing CIDR allocation from `pool` (`Ok(None)` when unallocated).
    fn read_ip_allocation<'a>(
        &'a self,
        _pool: &'a str,
        _key: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async {
            Err(ServiceError::ResourceManager(Box::new(
                crate::resource_manager::ResourceManagerError::Unavailable {
                    reason: "resource manager overlay not attached to transaction".to_owned(),
                },
            )))
        })
    }
}

/// Operation that triggers `pre_modification` / `post_modification` (`op` of NSO,
/// `NSO-PYAPI-CBCREATE-03`).
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::OperationModification::Creation,
///     nos_services::servicepoint::OperationModification::Deletion
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationModification {
    /// Instance creation.
    Creation,
    /// Instance modification.
    Modification,
    /// Instance deletion.
    Deletion,
}

/// Context of a `create` (`NSO-PYAPI-CBCREATE-01`, `NSO-SERVICE-MAPPING-07`): the transaction, the
/// service node, the properties. The root is implicit (`/`).
///
/// `Debug` written by hand: never the property values.
///
/// ```no_run
/// use nos_services::servicepoint::CallbackContext;
///
/// # fn example(c: &CallbackContext) {
/// println!("{} {}", c.point, c.service_path);
/// # }
/// ```
#[derive(Clone)]
pub struct CallbackContext {
    /// Service point.
    pub point: String,
    /// Key path of the instance (`/l3vpn:vpn{v1}`).
    pub service_path: String,
    /// Properties kept with the instance (empty at creation).
    pub properties: Properties,
    /// The service transaction (the call's write buffer).
    pub access: Arc<dyn ServiceTransactionAccess>,
    /// W3C trace context (`BRIEF-SIG-4`): filled by `nos-server` from the current span;
    /// `None`: the bridge creates one.
    pub traceparent: Option<String>,
    /// Maximum call timeout; `None`: the bridge's request timeout. The **shorter** of
    /// the two wins when both exist (proposal WP601, § 6.4): a caller may tighten
    /// the bridge's timeout, never lengthen it.
    pub timeout: Option<Duration>,
}

impl fmt::Debug for CallbackContext {
    /// Point, path and sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteRappel")
            .field("point", &self.point)
            .field("chemin_service", &self.service_path)
            .field("properties", &self.properties.len())
            .field("traceparent", &self.traceparent.is_some())
            .finish()
    }
}

/// Context of `pre_modification` / `post_modification`: `(tctx, op, kp, root, proplist)`. These
/// callbacks run **outside the scope tracked** by the service memory
/// (`NSO-SERVICE-MAPPING-09`, `-10`): their writes are not undone by FASTMAP.
///
/// ```no_run
/// use nos_services::servicepoint::ChangeContext;
///
/// # fn example(c: &ChangeContext) {
/// println!("{:?} {}", c.operation, c.service_path);
/// # }
/// ```
#[derive(Clone)]
pub struct ChangeContext {
    /// Service point.
    pub point: String,
    /// Operation that triggers the callback.
    pub operation: OperationModification,
    /// Key path of the instance.
    pub service_path: String,
    /// Properties of the instance.
    pub properties: Properties,
    /// The transaction (access outside the tracked buffer).
    pub access: Arc<dyn ServiceTransactionAccess>,
    /// W3C trace context.
    pub traceparent: Option<String>,
    /// Maximum timeout; `None`: the bridge's request timeout.
    pub timeout: Option<Duration>,
}

impl fmt::Debug for ChangeContext {
    /// Point, operation, path and sizes only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteModification")
            .field("point", &self.point)
            .field("operation", &self.operation)
            .field("chemin_service", &self.service_path)
            .field("properties", &self.properties.len())
            .finish()
    }
}

/// Successful result of a `create`: the properties to keep with the instance. The **writes** are
/// not returned here: they are already in the write buffer ([`ServiceTransactionAccess`]).
///
/// ```
/// use nos_services::servicepoint::CallbackResult;
///
/// assert!(CallbackResult::default().properties.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallbackResult {
    /// New properties (the `proplist` returned by `cb_create`); empty: nothing changes.
    pub properties: Properties,
}

/// Error of an external callback. `nos-services` does not know `CompatError`: the bridge converts its own
/// into this error, and WP616 files it under `ServiceError::CallbackFailed { point, reason }`
/// with the `reason` of the `Display` below (stable text, always naming the class, the timeout or
/// the VM).
///
/// ```
/// use nos_services::servicepoint::ExternalCallbackError;
///
/// let e = ExternalCallbackError::Exception {
///     class_name: "KeyError".to_owned(),
///     message: "x".to_owned(),
///     trace: String::new(),
/// };
/// assert!(e.to_string().contains("KeyError"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum ExternalCallbackError {
    /// No callback is registered for the point.
    #[error("no callback registered")]
    Absent,
    /// Exception from the external code. Texts **already sanitized and bounded** by the bridge (control
    /// characters replaced by spaces; `class_name` at most 256 bytes, `message` 1 024, `trace`
    /// 8 192): `nos-services` can copy them into a message without further precaution. The `Display`
    /// never writes the trace.
    #[error("exception {class_name} : {message}")]
    Exception {
        /// Class of the exception.
        class_name: String,
        /// Message.
        message: String,
        /// Trace (may be empty).
        trace: String,
    },
    /// Timeout exceeded.
    #[error("timeout exceeded ({timeout_ms} ms)")]
    TimeoutExceeded {
        /// The configured timeout.
        timeout_ms: u64,
    },
    /// The external process died.
    #[error("external process dead (VM {vm})")]
    VmDead {
        /// Name of the VM.
        vm: String,
    },
    /// Out-of-protocol response.
    #[error("protocol error : {reason}")]
    Protocol {
        /// Explanation.
        reason: String,
    },
    /// An M7 error during access to the transaction.
    #[error("{0}")]
    Service(Box<ServiceError>),
}

/// The change callbacks that the external code registered for a point (`EnregistrerPoint`).
///
/// ```
/// use nos_services::servicepoint::CallbackCapabilities;
///
/// let c = CallbackCapabilities { pre_modification: true, post_modification: false };
/// assert!(c.pre_modification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallbackCapabilities {
    /// `pre_modification` registered.
    pub pre_modification: bool,
    /// `post_modification` registered.
    pub post_modification: bool,
}

/// **External** service point callback (J6): equivalent of `cb_create`, `cb_pre_modification`,
/// `cb_post_modification` of NSO, run in another process. Usable in `Arc<dyn ...>`.
///
/// Rules: `create` starts from a blank slate and may be called as many times as needed
/// (`NSO-SERVICE-MAPPING-08`); a failure, a timeout or the death of the process leaves **nothing** (the
/// write buffer is discarded); the futures are `Send`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{
///     CallbackContext, ExternalCallbackError, FutureCallback, ExternalServiceCallback, CallbackResult,
/// };
///
/// struct Empty;
/// impl ExternalServiceCallback for Empty {
///     fn create(&self, _c: CallbackContext) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
///         Box::pin(async { Ok(CallbackResult::default()) })
///     }
/// }
/// let _r: Arc<dyn ExternalServiceCallback> = Arc::new(Empty);
/// ```
pub trait ExternalServiceCallback: Send + Sync {
    /// `create`: called on creation, on modification (after the reverse) and on redeployment.
    fn create(
        &self,
        context: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>>;

    /// `pre_modification`; by default does nothing (callback not registered).
    fn pre_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        let _ = context;
        Box::pin(async { Ok(()) })
    }

    /// `post_modification`; by default does nothing.
    fn post_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        let _ = context;
        Box::pin(async { Ok(()) })
    }

    /// Which change callbacks are registered; default: none.
    fn capabilities(&self) -> CallbackCapabilities {
        CallbackCapabilities::default()
    }

    /// XPath paths that the callback reads, for partial recomputation; default `["/"]` (conservative,
    /// like `ServiceCallback::dependencies`).
    fn dependencies(&self) -> Vec<String> {
        vec!["/".to_owned()]
    }
}

/// Synchronous J3 callback that calls a [`ExternalServiceCallback`]: this is what the registry files
/// under `Implementation::Callback` for an external point (see the module header).
///
/// `create` waits for the external future on the **current** tokio runtime. J6 guard (hardened):
/// `Handle::try_current()` is checked, then `runtime_flavor()`: if no runtime is running, or
/// if it is not **multi-threaded** (`RuntimeFlavor::MultiThread`), `create` immediately returns
/// `ServiceError::CallbackFailed { point, reason }` with a clear reason (`multi-thread tokio runtime
/// required` or `no tokio runtime`): never a panic, never a block. Otherwise it waits via
/// `tokio::task::block_in_place` + `Handle::block_on`. **Tests that go through this adapter
/// must be written `#[tokio::test(flavor = "multi_thread")]`** (to be required of WP616T and WP612T).
///
/// **Cost**: `CallbackContext::access` is a `Arc<dyn ServiceTransactionAccess>` `'static`; the adapter
/// therefore builds, for **each** `create`, a write buffer that owns a **copy** of the data tree
/// read by the template (cloning in O(tree size) per call). This is acceptable for J6
/// (a few instances) and to be measured by WP616; if the tree is a persistent structure (structural
/// sharing) cloning is free, otherwise the saving will come from making `compute` asynchronous.
///
/// **Root-cause fix**: making `CycleServices::compute` **asynchronous** would remove `block_in_place`
/// and the forced cloning. This reopens `cycle.rs`: it is a separate WP, **after J6** (noted in the
/// proposal, § 12).
///
/// **Who calls `pre_modification` and `post_modification`**: the adapter, in `create`, because the cycle
/// of J3 only knows `create`. Order: `pre_modification` (if `capabilities()` registered it), then the
/// external `create`, then `post_modification` (if registered) **only after** a successful `create`;
/// the operation is `Creation` if the instance is absent from the service memory, `Modification`
/// otherwise; `Deletion` is never produced in J6 (the J3 cycle has no entry point for
/// it: WP616 notes this as a limit). The write buffer is discarded if any of the three fails.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{ExternalCallbackAdapter, ExternalServiceCallback};
///
/// # fn example(callback: Arc<dyn ExternalServiceCallback>) {
/// let _a = ExternalCallbackAdapter::new("vpn-p1", callback);
/// # }
/// ```
pub struct ExternalCallbackAdapter {
    point: String,
    callback: Arc<dyn ExternalServiceCallback>,
    templates: Arc<RwLock<TemplateCatalog>>,
    /// Properties of the instances that were really applied (see `instance_committed`). They live
    /// in memory only: a restart of the process forgets them (the instance is then seen as new).
    properties: Mutex<BTreeMap<String, Properties>>,
    /// Properties computed by `create` and not applied yet: a dry run (preview, retry) only ever
    /// writes here, so it cannot change what the next real call sees.
    pending_properties: Mutex<BTreeMap<String, Properties>>,
    /// Properties kept in the store (read when the instance is not in `properties`).
    source: SharedPropertiesSource,
}

impl ExternalCallbackAdapter {
    /// Builds the adapter of a point. Function written.
    pub fn new(point: &str, callback: Arc<dyn ExternalServiceCallback>) -> ExternalCallbackAdapter {
        ExternalCallbackAdapter {
            point: point.to_owned(),
            callback,
            templates: Arc::new(RwLock::new(TemplateCatalog::default())),
            properties: Mutex::new(BTreeMap::new()),
            pending_properties: Mutex::new(BTreeMap::new()),
            source: SharedPropertiesSource::default(),
        }
    }

    fn with_templates(
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
        templates: Arc<RwLock<TemplateCatalog>>,
        source: SharedPropertiesSource,
    ) -> Self {
        Self {
            point: point.to_owned(),
            callback,
            templates,
            properties: Mutex::new(BTreeMap::new()),
            pending_properties: Mutex::new(BTreeMap::new()),
            source,
        }
    }

    /// Properties of an applied instance: the ones applied in this run, else the stored ones.
    fn kept_properties(&self, service_path: &str) -> Option<Properties> {
        if let Some(found) = self
            .properties
            .lock()
            .ok()
            .and_then(|kept| kept.get(service_path).cloned())
        {
            return Some(found);
        }
        let source = self
            .source
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        source.load(service_path)
    }

    /// The served point. Function written.
    pub fn point(&self) -> &str {
        &self.point
    }

    /// The external callback. Function written.
    pub fn callback(&self) -> &Arc<dyn ExternalServiceCallback> {
        &self.callback
    }
}

impl ServiceCallback for ExternalCallbackAdapter {
    /// See the type documentation. Body: WP616.
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let Some(handle) = tokio::runtime::Handle::try_current().ok() else {
            return Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: "no tokio runtime".to_owned(),
            });
        };
        if !matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            return Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: "runtime tokio multi-fils requis".to_owned(),
            });
        }
        let service_path = context.instance().to_string();
        let sandbox = Arc::new(Mutex::new(SandboxWrites::new(
            context,
            Arc::clone(&self.templates),
        )));
        let access: Arc<dyn ServiceTransactionAccess> = Arc::new(SandboxAccess {
            state: Arc::clone(&sandbox),
        });
        let kept = self.kept_properties(&service_path);
        let previous_properties = kept.clone().unwrap_or_default();
        let operation = if kept.is_some() {
            OperationModification::Modification
        } else {
            OperationModification::Creation
        };
        let ctx_mod = || ChangeContext {
            point: self.point.clone(),
            operation,
            service_path: service_path.clone(),
            properties: previous_properties.clone(),
            access: Arc::clone(&access),
            traceparent: None,
            timeout: None,
        };
        let ctx = CallbackContext {
            point: self.point.clone(),
            service_path: service_path.clone(),
            properties: previous_properties.clone(),
            access: Arc::clone(&access),
            traceparent: None,
            timeout: None,
        };
        let outcome = tokio::task::block_in_place(|| {
            handle.block_on(async {
                let capabilities = self.callback.capabilities();
                if capabilities.pre_modification {
                    self.callback.pre_modification(ctx_mod()).await?;
                }
                let (effects_pre, unshared_pre) = sandbox
                    .lock()
                    .map(|mut b| {
                        (
                            std::mem::take(&mut b.effects),
                            std::mem::take(&mut b.unshared_effects),
                        )
                    })
                    .unwrap_or_default();
                let outcome = self.callback.create(ctx).await?;
                let (effects_create, unshared_create) = sandbox
                    .lock()
                    .map(|mut b| {
                        (
                            std::mem::take(&mut b.effects),
                            std::mem::take(&mut b.unshared_effects),
                        )
                    })
                    .unwrap_or_default();
                if capabilities.post_modification {
                    self.callback.post_modification(ctx_mod()).await?;
                }
                let (mut effects_post, unshared_post, final_data) = sandbox
                    .lock()
                    .map(|mut b| {
                        (
                            std::mem::take(&mut b.effects),
                            std::mem::take(&mut b.unshared_effects),
                            Some(b.data.clone()),
                        )
                    })
                    .unwrap_or_default();
                let mut effects_pre = effects_pre;
                effects_pre.extend(unshared_pre);
                effects_post.extend(unshared_create);
                effects_post.extend(unshared_post);
                Ok::<_, ExternalCallbackError>((
                    outcome,
                    effects_pre,
                    effects_create,
                    effects_post,
                    final_data,
                ))
            })
        });
        match outcome {
            Ok((outcome, effects_pre, effects_create, effects_post, final_data)) => {
                if outcome.properties.len() > PROPERTIES_MAX {
                    return Err(ServiceError::CallbackFailed {
                        point: self.point.clone(),
                        reason: "number of properties above the limit".to_owned(),
                    });
                }
                // Only staged: `instance_committed` makes it definitive once the plan is applied.
                let staged = if outcome.properties.is_empty() {
                    previous_properties
                } else {
                    outcome.properties
                };
                if let Ok(mut pending) = self.pending_properties.lock() {
                    pending.insert(service_path, staged.clone());
                }
                let mut effects = Effects::new(effects_create)
                    .with_out_of_memory_effects(effects_pre, effects_post);
                if let Some(modified_data) = final_data
                    && &modified_data != context.data()
                {
                    effects = effects.with_modified_data(modified_data);
                }
                // Written with the instance, in the same commit (plan annex).
                Ok(if staged.is_empty() {
                    effects
                } else {
                    effects.with_properties(staged)
                })
            }
            Err(error) => Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: error.to_string(),
            }),
        }
    }

    /// Dependencies declared by the external callback.
    fn dependencies(&self) -> Vec<String> {
        self.callback.dependencies()
    }

    fn instance_committed(&self, instance: &crate::memory::IdInstance, removed: bool) {
        self.instance_committed_with_properties(instance, removed, None);
    }

    fn instance_committed_with_properties(
        &self,
        instance: &crate::memory::IdInstance,
        removed: bool,
        plan_properties: Option<Option<&Properties>>,
    ) {
        let service_path = instance.text().to_owned();
        let staged = self
            .pending_properties
            .lock()
            .ok()
            .and_then(|mut pending| pending.remove(&service_path));
        if let Ok(mut properties) = self.properties.lock() {
            if removed {
                properties.remove(&service_path);
            } else if let Some(from_plan) = plan_properties {
                properties.insert(service_path, from_plan.cloned().unwrap_or_default());
            } else if let Some(staged) = staged {
                properties.insert(service_path, staged);
            }
        }
    }
}

struct SandboxWrites {
    data: DataTree,
    instance: DataPath,
    configs: crate::memory::DevicesState,
    schemas: Arc<dyn SchemasProvider>,
    limits: crate::template::evaluation::TemplateLimits,
    templates: Arc<RwLock<TemplateCatalog>>,
    base_variables: BTreeMap<String, String>,
    resource_overlay: Option<Arc<Mutex<crate::resource_manager::overlay::AllocationOverlay>>>,
    effects: Vec<DeviceEffect>,
    unshared_effects: Vec<DeviceEffect>,
    read_only: bool,
    operational_only: bool,
}

impl SandboxWrites {
    fn new(ctx: &TemplateContext<'_>, templates: Arc<RwLock<TemplateCatalog>>) -> Self {
        Self {
            data: ctx.data().clone(),
            instance: ctx.instance().clone(),
            configs: ctx.configs().cloned().unwrap_or_default(),
            schemas: Arc::clone(ctx.schemas()),
            limits: ctx.limits(),
            templates,
            base_variables: ctx.variables_map().clone(),
            resource_overlay: ctx.resource_overlay().cloned(),
            effects: Vec::new(),
            unshared_effects: Vec::new(),
            read_only: false,
            operational_only: false,
        }
    }
}

#[derive(Clone)]
struct SandboxAccess {
    state: Arc<Mutex<SandboxWrites>>,
}

/// Handle returned by [`create_sandbox`] allowing the nano-service engine to reuse the exact
/// same write-buffered [`ServiceTransactionAccess`] as regular external service callbacks.
pub(crate) struct SandboxDrain {
    state: Arc<Mutex<SandboxWrites>>,
}

impl SandboxDrain {
    /// Extracts all device effects (shared and unshared) and the final sandbox `DataTree`.
    pub(crate) fn take_effects_and_data(
        &self,
    ) -> (Vec<DeviceEffect>, Vec<DeviceEffect>, Option<DataTree>) {
        self.state
            .lock()
            .map(|mut s| {
                (
                    std::mem::take(&mut s.effects),
                    std::mem::take(&mut s.unshared_effects),
                    Some(s.data.clone()),
                )
            })
            .unwrap_or_default()
    }
}

/// Creates a write-buffered [`ServiceTransactionAccess`] backed by a copy of `context`.
pub(crate) fn create_sandbox(
    context: &TemplateContext<'_>,
    templates: Arc<RwLock<TemplateCatalog>>,
) -> (Arc<dyn ServiceTransactionAccess>, SandboxDrain) {
    let state = Arc::new(Mutex::new(SandboxWrites::new(context, templates)));
    let access: Arc<dyn ServiceTransactionAccess> = Arc::new(SandboxAccess {
        state: Arc::clone(&state),
    });
    (access, SandboxDrain { state })
}

/// Creates a read-only [`ServiceTransactionAccess`] over a snapshot of server/inventory `data` and
/// per-device `configs`. Used by MAAPI read sessions, action callbacks, and validation callbacks.
pub fn create_read_only_sandbox(
    data: DataTree,
    configs: crate::memory::DevicesState,
    schemas: Arc<dyn SchemasProvider>,
) -> Arc<dyn ServiceTransactionAccess> {
    create_read_only_sandbox_with_resources(data, configs, schemas, None)
}

/// Creates a read-only [`ServiceTransactionAccess`] with an optional read-only
/// [`crate::resource_manager::overlay::AllocationOverlay`] for querying existing pool allocations.
pub fn create_read_only_sandbox_with_resources(
    data: DataTree,
    configs: crate::memory::DevicesState,
    schemas: Arc<dyn SchemasProvider>,
    resource_overlay: Option<Arc<Mutex<crate::resource_manager::overlay::AllocationOverlay>>>,
) -> Arc<dyn ServiceTransactionAccess> {
    let state = Arc::new(Mutex::new(SandboxWrites {
        data,
        instance: DataPath::root(),
        configs,
        schemas,
        limits: crate::template::evaluation::TemplateLimits::default(),
        templates: Arc::new(RwLock::new(TemplateCatalog::default())),
        base_variables: BTreeMap::new(),
        resource_overlay,
        effects: Vec::new(),
        unshared_effects: Vec::new(),
        read_only: true,
        operational_only: false,
    }));
    Arc::new(SandboxAccess { state })
}

/// Write buffer returned for a MAAPI transaction on operational data.
pub struct OperationalTransactionBuffer {
    state: Arc<Mutex<SandboxWrites>>,
}

impl OperationalTransactionBuffer {
    /// Copies the current operational write buffer for an atomic apply.
    pub fn snapshot(&self) -> Result<DataTree, ServiceError> {
        self.state
            .lock()
            .map(|state| state.data.clone())
            .map_err(|_| path_error("/", "operational transaction unavailable"))
    }
}

/// Creates a write-buffered access that refuses edits to configuration nodes and device config.
pub fn create_operational_sandbox(
    data: DataTree,
    configs: crate::memory::DevicesState,
    schemas: Arc<dyn SchemasProvider>,
) -> (
    Arc<dyn ServiceTransactionAccess>,
    OperationalTransactionBuffer,
) {
    let state = Arc::new(Mutex::new(SandboxWrites {
        data,
        instance: DataPath::root(),
        configs,
        schemas,
        limits: crate::template::evaluation::TemplateLimits::default(),
        templates: Arc::new(RwLock::new(TemplateCatalog::default())),
        base_variables: BTreeMap::new(),
        resource_overlay: None,
        effects: Vec::new(),
        unshared_effects: Vec::new(),
        read_only: false,
        operational_only: true,
    }));
    (
        Arc::new(SandboxAccess {
            state: Arc::clone(&state),
        }),
        OperationalTransactionBuffer { state },
    )
}

fn path_error(text: &str, reason: &str) -> ServiceError {
    ServiceError::Data(Box::new(DataError::SyntaxPath {
        text: text.to_owned(),
        position: 0,
        reason: reason.to_owned(),
    }))
}

fn require_operational_path(sandbox: &SandboxWrites, path: &DataPath) -> Result<(), ServiceError> {
    if sandbox.operational_only {
        let schema_path = schema_path_of(path);
        let is_config = sandbox
            .data
            .schema()
            .node(&schema_path)
            .ok()
            .or_else(|| resolve_schema_node(sandbox.data.schema(), &schema_path))
            .is_some_and(|node| node.is_config());
        if is_config {
            return Err(path_error(
                &path.to_string(),
                "operational transaction cannot modify configuration data",
            ));
        }
    }
    Ok(())
}

fn parse_path(text: &str) -> Result<DataPath, ServiceError> {
    if text.len() > PATH_LENGTH_MAX {
        return Err(path_error(text, "path too long"));
    }
    DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))
}

/// Template variables arrive as XPath expressions already formatted by the client: the string
/// literal `'pe0'` stands for the text `pe0`. Any other expression (number, name) is kept as is.
#[cfg(test)]
fn variable_text(raw: &str) -> String {
    let text = raw.trim();
    let bytes = text.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'\'' | b'"')
        && bytes[bytes.len() - 1] == bytes[0]
        && !text[1..text.len() - 1].contains(char::from(bytes[0]))
    {
        return text[1..text.len() - 1].to_owned();
    }
    raw.to_owned()
}

fn evaluate_template_variable(
    data: &DataTree,
    context_path: &DataPath,
    service_path: &DataPath,
    prefixes: &nos_data::xpath::Prefixes,
    current_vars: &BTreeMap<String, String>,
    template_name: &str,
    raw: &str,
) -> Result<String, ServiceError> {
    let text = raw.trim();
    let bytes = text.as_bytes();
    if bytes.len() >= 2
        && matches!(bytes[0], b'\'' | b'"')
        && bytes[bytes.len() - 1] == bytes[0]
        && !text[1..text.len() - 1].contains(char::from(bytes[0]))
    {
        return Ok(text[1..text.len() - 1].to_owned());
    }
    let pos = PositionTemplate::new_value(template_name, 1, 1);
    let expr = nos_data::xpath::Expression::parse(text, prefixes).map_err(|error| {
        ServiceError::Template(Box::new(TemplateError::ExpressionXPath {
            position: pos.clone(),
            error: Box::new(error),
        }))
    })?;
    let mut xpath_ctx = nos_data::xpath::XPathContext::new(data, context_path)
        .with_string_comparison(true)
        .with_nso_extensions();
    if !service_path.is_root() {
        xpath_ctx = xpath_ctx.with_variable(
            "SERVICE",
            nos_data::xpath::XPathValue::Nodes(vec![service_path.clone()]),
        );
    }
    for (k, v) in current_vars {
        xpath_ctx = xpath_ctx.with_variable(k, nos_data::xpath::XPathValue::Chain(v.clone()));
    }
    let val = expr.evaluate(&xpath_ctx).map_err(|error| {
        ServiceError::Template(Box::new(TemplateError::ExpressionXPath {
            position: pos.clone(),
            error: Box::new(error),
        }))
    })?;
    val.as_chain(&xpath_ctx).map_err(|error| {
        ServiceError::Template(Box::new(TemplateError::ExpressionXPath {
            position: pos,
            error: Box::new(error),
        }))
    })
}

/// Splits a key path on the `/` that are not inside `[..]`, `{..}` or quotes.
fn split_keypath(text: &str) -> Vec<&str> {
    let mut steps = Vec::new();
    let (mut depth, mut quote, mut escaped, mut from) = (0usize, None::<char>, false, 0usize);
    for (i, c) in text.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            '/' if depth == 0 => {
                steps.push(&text[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    steps.push(&text[from..]);
    steps
}

/// Values of a key group `{k1 "k 2"}`: blank-separated, optionally quoted.
fn keypath_values(group: &str) -> Option<Vec<String>> {
    let mut values = Vec::new();
    let mut chars = group.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            return Some(values);
        };
        let mut value = String::new();
        if first == '"' || first == '\'' {
            chars.next();
            loop {
                match chars.next()? {
                    '\\' if first == '"' => value.push(chars.next()?),
                    c if c == first => break,
                    c => value.push(c),
                }
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                value.push(c);
                chars.next();
            }
        }
        values.push(value);
    }
}

/// Quotes a value for the `[k="v"]` path syntax.
fn predicate_literal(value: &str) -> String {
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\t', "\\t");
    format!("\"{escaped}\"")
}

/// Resolves a module name or YANG prefix (`ncs` -> `tailf-ncs`) against `schema`.
fn resolve_module_or_prefix<'a>(
    schema: &'a nos_yang::context::YangContext,
    token: &'a str,
) -> &'a str {
    if schema.module_ref(token).is_some() {
        return token;
    }
    if let Some(m) = schema
        .modules_ref()
        .iter()
        .find(|m| m.implemented && m.path_prefix == token)
    {
        return m.name.as_str();
    }
    if let Some(m) = schema.modules_ref().iter().find(|m| m.path_prefix == token) {
        return m.name.as_str();
    }
    token
}

/// Collects `prefix -> module_name` mappings for all modules loaded in `schema`.
fn schema_prefix_map(schema: &nos_yang::context::YangContext) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for m in schema.modules_ref() {
        if !m.path_prefix.is_empty() && !m.implemented {
            map.entry(m.path_prefix.clone())
                .or_insert_with(|| m.name.clone());
        }
    }
    for m in schema.modules_ref() {
        if !m.path_prefix.is_empty() && m.implemented {
            map.insert(m.path_prefix.clone(), m.name.clone());
        }
    }
    map
}

/// NSO key paths write the keys of an entry in braces (`iface{eth0}`, `acl{a "b c"}`); the paths of
/// the data layer write predicates (`iface[name="eth0"]`). Converts the first form into the second
/// with the keys of the schema and canonicalizes YANG module prefixes to module names.
fn keypath_to_predicates(
    text: &str,
    schema: &nos_yang::context::YangContext,
) -> Result<String, ServiceError> {
    let steps = split_keypath(text);
    let mut output = String::with_capacity(text.len() + 16);
    let mut schema_path = String::new();
    let mut previous_module = String::new();
    let mut saw_step = false;
    for (index, step) in steps.iter().enumerate() {
        if index > 0 {
            output.push('/');
        }
        if step.is_empty() {
            continue;
        }
        // The name ends at the first `[` or `{`.
        let name_end = step.find(['[', '{']).unwrap_or(step.len());
        let name = &step[..name_end];
        let rest = &step[name_end..];
        let (module, local) = match name.split_once(':') {
            Some((module, local)) => (Some(resolve_module_or_prefix(schema, module)), local),
            None if !saw_step => {
                let mut matches = schema
                    .roots()
                    .into_iter()
                    .filter(|r| r.name() == name)
                    .map(|r| r.module());
                let resolved = matches.next();
                (resolved, name)
            }
            None => (None, name),
        };
        saw_step = true;
        schema_path.push('/');
        if let Some(module) = module {
            if module != previous_module {
                schema_path.push_str(module);
                schema_path.push(':');
                previous_module = module.to_owned();
            }
            output.push_str(module);
            output.push(':');
            output.push_str(local);
        } else {
            output.push_str(local);
        }
        schema_path.push_str(local);
        if let Some(group) = rest.strip_prefix('{') {
            let Some(close) = group.rfind('}') else {
                return Err(path_error(text, "closing brace missing"));
            };
            let (keys_text, after) = (&group[..close], &group[close + 1..]);
            let values = keypath_values(keys_text)
                .ok_or_else(|| path_error(text, "unterminated quoted key"))?;
            let node = schema
                .node(&schema_path)
                .map_err(|_| path_error(text, "node missing from the schema"))?;
            if node.kind() == nos_yang::schema::NodeKind::LeavesList {
                let [value] = values.as_slice() else {
                    return Err(path_error(text, "one value expected for a leaf-list entry"));
                };
                output.push_str(&format!("[.={}]", predicate_literal(value)));
            } else {
                let names: Vec<String> = node
                    .keys()
                    .iter()
                    .map(|key| key.name().to_owned())
                    .collect();
                if names.is_empty() || names.len() != values.len() {
                    return Err(path_error(text, "number of keys does not match the list"));
                }
                for (key, value) in names.iter().zip(&values) {
                    output.push_str(&format!("[{key}={}]", predicate_literal(value)));
                }
            }
            output.push_str(after);
        } else {
            output.push_str(rest);
        }
    }
    Ok(output)
}

fn parse_data_path(
    text: &str,
    schema: &nos_yang::context::YangContext,
) -> Result<DataPath, ServiceError> {
    if text.len() > PATH_LENGTH_MAX {
        return Err(path_error(text, "path too long"));
    }
    parse_path(&keypath_to_predicates(text, schema)?)
}

enum DeviceConfigTarget {
    /// The `.../device{<id>}/config` container itself (children are the device's root nodes).
    Root { device: String },
    /// A path strictly underneath `.../device{<id>}/config/<suffix>`.
    SubPath { device: String, suffix: String },
}

fn is_ncs_step_name(raw_name: &str, expected_local: &str) -> bool {
    match raw_name.split_once(':') {
        Some((m, local)) => matches!(m, "tailf-ncs" | "ncs") && local == expected_local,
        None => raw_name == expected_local,
    }
}

fn extract_device_key(rest: &str) -> Option<String> {
    if let Some(group) = rest.strip_prefix('{') {
        let close = group.rfind('}')?;
        if !group[close + 1..].is_empty() {
            return None;
        }
        let values = keypath_values(&group[..close])?;
        if values.len() == 1 {
            return Some(values.into_iter().next().unwrap_or_default());
        }
        return None;
    }
    if let Some(pred) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let (k, v) = pred.split_once('=')?;
        let k_local = k.trim().split_once(':').map_or(k.trim(), |(_, l)| l);
        if k_local != "name" {
            return None;
        }
        let v = v.trim();
        if let Some(inner) = v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
            return Some(inner.to_owned());
        }
        if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    match chars.next()? {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                } else {
                    out.push(c);
                }
            }
            return Some(out);
        }
        return Some(v.to_owned());
    }
    None
}

/// Recognizes `/[ncs:|tailf-ncs:]devices/[ncs:|tailf-ncs:]device{<id>}/[ncs:|tailf-ncs:]config[/...]`.
/// Any path outside `.../config` (e.g. `.../device{r1}`, `.../device{r1}/device-type/netconf/ned-id`)
/// returns `Ok(None)` so it is served from the inventory/server `DataTree`.
fn split_device_config_path(text: &str) -> Result<Option<DeviceConfigTarget>, ServiceError> {
    if text.len() > PATH_LENGTH_MAX {
        return Err(path_error(text, "path too long"));
    }
    let raw_steps = split_keypath(text);
    let steps: Vec<&str> = raw_steps.into_iter().filter(|s| !s.is_empty()).collect();
    if steps.len() < 3 {
        return Ok(None);
    }
    if !is_ncs_step_name(steps[0], "devices") {
        return Ok(None);
    }
    let dev_end = steps[1].find(['[', '{']).unwrap_or(steps[1].len());
    let dev_name = &steps[1][..dev_end];
    let dev_rest = &steps[1][dev_end..];
    if !is_ncs_step_name(dev_name, "device") || dev_rest.is_empty() {
        return Ok(None);
    }
    if !is_ncs_step_name(steps[2], "config") {
        return Ok(None);
    }
    let device = extract_device_key(dev_rest)
        .filter(|d| !d.is_empty())
        .ok_or_else(|| path_error(text, "empty device identifier"))?;
    if steps.len() == 3 {
        return Ok(Some(DeviceConfigTarget::Root { device }));
    }
    let suffix = format!("/{}", steps[3..].join("/"));
    Ok(Some(DeviceConfigTarget::SubPath { device, suffix }))
}

fn device_subpath(
    device: &str,
    suffix: &str,
    schemas: &Arc<dyn SchemasProvider>,
) -> Result<(Arc<nos_yang::context::YangContext>, DataPath), ServiceError> {
    let schema = schemas
        .schema(device)
        .ok_or_else(|| ServiceError::AbsentDeviceSchema {
            device: device.to_owned(),
        })?;
    let path = parse_data_path(suffix, &schema)?;
    Ok((schema, path))
}

fn resolve_schema_node<'c>(
    schema: &'c nos_yang::context::YangContext,
    raw_path: &str,
) -> Option<nos_yang::schema::NodeSchema<'c>> {
    let steps: Vec<&str> = split_keypath(raw_path)
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    if steps.is_empty() {
        return None;
    }
    let mut normalized = String::new();
    let mut prev_mod = String::new();
    let mut parsed_steps: Vec<(Option<&str>, &str)> = Vec::with_capacity(steps.len());
    for (idx, step) in steps.iter().enumerate() {
        let name_end = step.find(['[', '{']).unwrap_or(step.len());
        let name = &step[..name_end];
        let (module, local) = match name.split_once(':') {
            Some((m, l)) => (Some(resolve_module_or_prefix(schema, m)), l),
            None if idx == 0 => {
                let resolved = schema
                    .roots()
                    .into_iter()
                    .find(|r| r.name() == name)
                    .map(|r| r.module());
                (resolved, name)
            }
            None => (None, name),
        };
        parsed_steps.push((module, local));
        normalized.push('/');
        if let Some(m) = module
            && m != prev_mod
        {
            normalized.push_str(m);
            normalized.push(':');
            prev_mod = m.to_owned();
        }
        normalized.push_str(local);
    }
    if let Ok(node) = schema.node(&normalized) {
        return Some(node);
    }
    // Fallback walk through Choice and Case nodes (which `YangContext::node` skips).
    let (first_mod, first_local) = parsed_steps[0];
    let mut current = schema
        .roots()
        .into_iter()
        .find(|r| r.name() == first_local && first_mod.is_none_or(|m| r.module() == m))?;
    for &(step_mod, step_local) in &parsed_steps[1..] {
        let wanted_mod = step_mod.unwrap_or(current.module());
        let next = current
            .children()
            .into_iter()
            .find(|c| c.name() == step_local && c.module() == wanted_mod)
            .or_else(|| current.child(Some(wanted_mod), step_local))?;
        current = next;
    }
    Some(current)
}

fn describe_schema_node(n: nos_yang::schema::NodeSchema<'_>) -> NodeDescription {
    match n.kind() {
        nos_yang::schema::NodeKind::Choice => NodeDescription {
            name: n.name().to_owned(),
            namespace: n.namespace().to_owned(),
            kind: NodeKind::Other,
            type_yang: Some("choice".to_owned()),
            keys: Vec::new(),
            children: n
                .children()
                .iter()
                .map(|c| {
                    if c.module() == n.module() {
                        c.name().to_owned()
                    } else {
                        format!("{}:{}", c.module(), c.name())
                    }
                })
                .collect(),
            presence: false,
            config: n.is_config(),
        },
        nos_yang::schema::NodeKind::Case => NodeDescription {
            name: n.name().to_owned(),
            namespace: n.namespace().to_owned(),
            kind: NodeKind::Other,
            type_yang: Some("case".to_owned()),
            keys: Vec::new(),
            children: n
                .children_data()
                .iter()
                .map(|c| {
                    if c.module() == n.module() {
                        c.name().to_owned()
                    } else {
                        format!("{}:{}", c.module(), c.name())
                    }
                })
                .collect(),
            presence: false,
            config: n.is_config(),
        },
        _ => {
            let (kind, presence) = match n.kind() {
                nos_yang::schema::NodeKind::Container { presence } => {
                    (NodeKind::Container, presence)
                }
                nos_yang::schema::NodeKind::List => (NodeKind::List, false),
                nos_yang::schema::NodeKind::Leaf => (NodeKind::Leaf, false),
                nos_yang::schema::NodeKind::LeavesList => (NodeKind::LeafList, false),
                _ => (NodeKind::Other, false),
            };
            let mut children: Vec<String> = n
                .children_data()
                .iter()
                .map(|x| {
                    if x.module() == n.module() {
                        x.name().to_owned()
                    } else {
                        format!("{}:{}", x.module(), x.name())
                    }
                })
                .collect();
            for x in n.children() {
                if x.kind() == nos_yang::schema::NodeKind::Choice {
                    let entry = if x.module() == n.module() {
                        x.name().to_owned()
                    } else {
                        format!("{}:{}", x.module(), x.name())
                    };
                    if !children.contains(&entry) {
                        children.push(entry);
                    }
                }
            }
            NodeDescription {
                name: n.name().to_owned(),
                namespace: n.namespace().to_owned(),
                kind,
                type_yang: n.leaf_type().map(|t| format_yang_type(&t)),
                keys: n.keys().iter().map(|k| k.name().to_owned()).collect(),
                children,
                presence,
                config: n.is_config(),
            }
        }
    }
}

fn effects_from_template(
    sandbox: &mut SandboxWrites,
    effects: Effects,
    unshared: bool,
) -> Result<(), ServiceError> {
    for effect in effects.effects() {
        if !sandbox.configs.contains_key(&effect.device) {
            let schema = sandbox.schemas.schema(&effect.device).ok_or_else(|| {
                ServiceError::AbsentDeviceSchema {
                    device: effect.device.clone(),
                }
            })?;
            sandbox
                .configs
                .insert(effect.device.clone(), DataTree::new(schema));
        }
        let config = sandbox.configs.get_mut(&effect.device).ok_or_else(|| {
            ServiceError::AbsentDeviceSchema {
                device: effect.device.clone(),
            }
        })?;
        crate::memory::apply_effect(config, effect)?;
        if unshared {
            sandbox.unshared_effects.push(effect.clone());
        } else {
            sandbox.effects.push(effect.clone());
        }
    }
    Ok(())
}

fn schema_path_of(path: &DataPath) -> String {
    let mut out = String::new();
    let mut prev_mod = String::new();
    for step in path.steps() {
        out.push('/');
        if let Some(module) = step.module.as_deref()
            && module != prev_mod
        {
            out.push_str(module);
            out.push(':');
            prev_mod = module.to_owned();
        }
        out.push_str(&step.name);
    }
    if out.is_empty() { "/".to_owned() } else { out }
}

fn delete_tree_path(tree: &mut DataTree, target: &DataPath) -> Result<(), ServiceError> {
    let last_unpredicated = target
        .last_step()
        .is_some_and(|s| matches!(s.predicate, nos_data::path::Predicate::NoneValue));
    if last_unpredicated {
        let entry_paths: Option<Vec<DataPath>> = tree
            .schema()
            .node(&schema_path_of(target))
            .ok()
            .filter(|node| {
                matches!(
                    node.kind(),
                    nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
                )
            })
            .map(|node| {
                let is_ll = node.kind() == nos_yang::schema::NodeKind::LeavesList;
                let key_names: Vec<String> =
                    node.keys().iter().map(|k| k.name().to_owned()).collect();
                let batch = list_tree_keys(tree, target, None, KEY_BATCH_MAX);
                let mut paths = Vec::with_capacity(batch.keys.len());
                for key_vals in batch.keys {
                    let entry_text = if is_ll {
                        let [v] = key_vals.as_slice() else { continue };
                        format!("{}[.={}]", target, predicate_literal(v))
                    } else {
                        let mut s = target.to_string();
                        for (k, v) in key_names.iter().zip(&key_vals) {
                            s.push_str(&format!("[{k}={}]", predicate_literal(v)));
                        }
                        s
                    };
                    if let Ok(entry_path) = parse_path(&entry_text) {
                        paths.push(entry_path);
                    }
                }
                paths
            });
        if let Some(paths) = entry_paths {
            for entry_path in paths {
                let _ = tree.delete(&entry_path);
            }
            return Ok(());
        }
    }
    tree.delete(target)
        .map(|_| ())
        .map_err(|e| ServiceError::Data(Box::new(e)))
}

fn exists_tree_path(tree: &DataTree, target: &DataPath) -> bool {
    if tree.obtain(target).is_some() {
        return true;
    }
    let last_unpredicated = target
        .last_step()
        .is_some_and(|s| matches!(s.predicate, nos_data::path::Predicate::NoneValue));
    if last_unpredicated
        && let Ok(node) = tree.schema().node(&schema_path_of(target))
        && matches!(
            node.kind(),
            nos_yang::schema::NodeKind::List | nos_yang::schema::NodeKind::LeavesList
        )
    {
        return !list_tree_keys(tree, target, None, 1).keys.is_empty();
    }
    false
}

fn list_tree_keys(
    tree: &DataTree,
    path: &DataPath,
    since: Option<&[String]>,
    batch_size: u32,
) -> KeyBatch {
    let Ok(schema_list) = tree.schema().node(&schema_path_of(path)) else {
        return KeyBatch::default();
    };
    let parent = path.parent();
    let entries = match parent.filter(|p| !p.is_root()) {
        Some(parent) => tree
            .obtain(&parent)
            .map(|view| view.children())
            .unwrap_or_default(),
        None => tree.roots(),
    };
    let mut keys: Vec<Vec<String>> = if schema_list.kind() == nos_yang::schema::NodeKind::LeavesList
    {
        entries
            .into_iter()
            .filter(|view| view.schema().id() == schema_list.id())
            .filter_map(|entry| entry.value().map(|v| vec![v.canonical_form()]))
            .filter(|keys| since.is_none_or(|previous_entry| keys.as_slice() > previous_entry))
            .collect()
    } else if schema_list.kind() == nos_yang::schema::NodeKind::List {
        let key_names: Vec<String> = schema_list
            .keys()
            .iter()
            .map(|key| key.name().to_owned())
            .collect();
        if key_names.is_empty() {
            return KeyBatch::default();
        }
        entries
            .into_iter()
            .filter(|view| view.schema().id() == schema_list.id())
            .filter_map(|entry| {
                let children = entry.children();
                let mut values = Vec::with_capacity(key_names.len());
                for name in &key_names {
                    let value = children
                        .iter()
                        .find(|child| child.name() == name)
                        .and_then(|child| child.value().map(DataValue::canonical_form))?;
                    values.push(value);
                }
                Some(values)
            })
            .filter(|keys| since.is_none_or(|previous_entry| keys.as_slice() > previous_entry))
            .collect()
    } else {
        return KeyBatch::default();
    };
    let limit = batch_size.min(KEY_BATCH_MAX) as usize;
    if keys.len() > limit {
        keys.truncate(limit);
        let resumption = keys.last().cloned();
        KeyBatch { keys, resumption }
    } else {
        KeyBatch {
            keys,
            resumption: None,
        }
    }
}

fn escape_yang_type_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | ',' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn format_yang_type(leaf_type: &nos_yang::schema::LeafType<'_>) -> String {
    use nos_yang::schema::TypeKind;
    match leaf_type.kind() {
        TypeKind::Int8 => "int8".to_owned(),
        TypeKind::Int16 => "int16".to_owned(),
        TypeKind::Int32 => "int32".to_owned(),
        TypeKind::Int64 => "int64".to_owned(),
        TypeKind::Uint8 => "uint8".to_owned(),
        TypeKind::Uint16 => "uint16".to_owned(),
        TypeKind::Uint32 => "uint32".to_owned(),
        TypeKind::Uint64 => "uint64".to_owned(),
        TypeKind::Decimal64 { .. } => "decimal64".to_owned(),
        TypeKind::Chain => "string".to_owned(),
        TypeKind::Boolean => "boolean".to_owned(),
        TypeKind::Binary => "binary".to_owned(),
        TypeKind::Leafref => "leafref".to_owned(),
        TypeKind::Identityref => "identityref".to_owned(),
        TypeKind::Empty => "empty".to_owned(),
        TypeKind::Union => "union".to_owned(),
        TypeKind::InstanceIdentifier => "instance-identifier".to_owned(),
        TypeKind::Enumeration => {
            let enums = leaf_type.enumerations();
            if enums.is_empty() {
                "enumeration".to_owned()
            } else {
                let encoded = enums
                    .into_iter()
                    .map(|(name, value)| format!("{}={value}", escape_yang_type_token(&name)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("enumeration:{encoded}")
            }
        }
        TypeKind::Bits => {
            let bits = leaf_type.bits();
            if bits.is_empty() {
                "bits".to_owned()
            } else {
                let encoded = bits
                    .into_iter()
                    .map(|(name, position)| format!("{}={position}", escape_yang_type_token(&name)))
                    .collect::<Vec<_>>()
                    .join(",");
                format!("bits:{encoded}")
            }
        }
    }
}

impl ServiceTransactionAccess for SandboxAccess {
    fn read<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async move {
            let sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { .. }) => Ok(None),
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    let (schema, c) = device_subpath(&device, &suffix, &sandbox.schemas)?;
                    if let Some(config) = sandbox.configs.get(&device) {
                        return Ok(config
                            .obtain(&c)
                            .and_then(|v| v.value().map(DataValue::canonical_form)));
                    }
                    let empty = DataTree::new(schema);
                    Ok(empty
                        .obtain(&c)
                        .and_then(|v| v.value().map(DataValue::canonical_form)))
                }
                None => {
                    let c = parse_data_path(path, sandbox.data.schema())?;
                    Ok(sandbox
                        .data
                        .obtain(&c)
                        .and_then(|v| v.value().map(DataValue::canonical_form)))
                }
            }
        })
    }
    fn write<'a>(
        &'a self,
        path: &'a str,
        value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            if value.len() > VALUE_LENGTH_MAX {
                return Err(path_error(path, "value too long"));
            }
            let mut sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            if sandbox.read_only {
                return Err(path_error(path, "read-only transaction"));
            }
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { .. }) => {
                    return Err(path_error(
                        path,
                        "cannot write leaf value to device config root",
                    ));
                }
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    if sandbox.operational_only {
                        return Err(path_error(
                            path,
                            "operational transaction cannot modify device configuration",
                        ));
                    }
                    let (schema, c) = device_subpath(&device, &suffix, &sandbox.schemas)?;
                    if !sandbox.configs.contains_key(&device) {
                        sandbox
                            .configs
                            .insert(device.clone(), DataTree::new(schema));
                    }
                    let config = sandbox.configs.get_mut(&device).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: device.clone(),
                        }
                    })?;
                    config
                        .define_text(&c, value)
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                    let value_canonical = config.obtain(&c).and_then(|v| v.value().cloned());
                    sandbox.effects.push(DeviceEffect {
                        device,
                        path: c,
                        operation: OperationTemplate::Merge,
                        value: value_canonical,
                        insertion: None,
                    });
                }
                None => {
                    let target = parse_data_path(path, sandbox.data.schema())?;
                    require_operational_path(&sandbox, &target)?;
                    sandbox
                        .data
                        .define_text(&target, value)
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                }
            }
            Ok(())
        })
    }
    fn create<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            if b.read_only {
                return Err(path_error(path, "read-only transaction"));
            }
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { .. }) => {
                    return Err(path_error(path, "cannot create device config root"));
                }
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    if b.operational_only {
                        return Err(path_error(
                            path,
                            "operational transaction cannot modify device configuration",
                        ));
                    }
                    let (schema, c) = device_subpath(&device, &suffix, &b.schemas)?;
                    if !b.configs.contains_key(&device) {
                        b.configs.insert(device.clone(), DataTree::new(schema));
                    }
                    let a = b.configs.get_mut(&device).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: device.clone(),
                        }
                    })?;
                    a.create(&c).map_err(|e| ServiceError::Data(Box::new(e)))?;
                    b.effects.push(DeviceEffect {
                        device,
                        path: c,
                        operation: OperationTemplate::Creation,
                        value: None,
                        insertion: None,
                    });
                }
                None => {
                    let target = parse_data_path(path, b.data.schema())?;
                    require_operational_path(&b, &target)?;
                    b.data
                        .create(&target)
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                }
            }
            Ok(())
        })
    }
    fn delete<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            if b.read_only {
                return Err(path_error(path, "read-only transaction"));
            }
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { .. }) => {
                    return Err(path_error(path, "cannot delete device config root"));
                }
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    if b.operational_only {
                        return Err(path_error(
                            path,
                            "operational transaction cannot modify device configuration",
                        ));
                    }
                    let (schema, c) = device_subpath(&device, &suffix, &b.schemas)?;
                    if !b.configs.contains_key(&device) {
                        b.configs.insert(device.clone(), DataTree::new(schema));
                    }
                    let a = b.configs.get_mut(&device).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: device.clone(),
                        }
                    })?;
                    delete_tree_path(a, &c)?;
                    b.effects.push(DeviceEffect {
                        device,
                        path: c,
                        operation: OperationTemplate::Deletion,
                        value: None,
                        insertion: None,
                    });
                }
                None => {
                    let target = parse_data_path(path, b.data.schema())?;
                    require_operational_path(&b, &target)?;
                    delete_tree_path(&mut b.data, &target)?;
                }
            }
            Ok(())
        })
    }
    fn exists<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { device }) => {
                    if b.configs.contains_key(&device) || b.schemas.schema(&device).is_some() {
                        return Ok(true);
                    }
                    let dev_path = format!(
                        "/tailf-ncs:devices/device[name={}]",
                        predicate_literal(&device)
                    );
                    Ok(parse_data_path(&dev_path, b.data.schema())
                        .ok()
                        .is_some_and(|p| exists_tree_path(&b.data, &p)))
                }
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    let (schema, c) = device_subpath(&device, &suffix, &b.schemas)?;
                    if let Some(config) = b.configs.get(&device) {
                        return Ok(exists_tree_path(config, &c));
                    }
                    Ok(exists_tree_path(&DataTree::new(schema), &c))
                }
                None => Ok(exists_tree_path(
                    &b.data,
                    &parse_data_path(path, b.data.schema())?,
                )),
            }
        })
    }
    fn list_keys<'a>(
        &'a self,
        path: &'a str,
        since: Option<&'a [String]>,
        batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>> {
        Box::pin(async move {
            let sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { .. }) => Ok(KeyBatch::default()),
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    if sandbox.operational_only {
                        return Err(path_error(
                            path,
                            "operational transaction cannot modify device configuration",
                        ));
                    }
                    let (schema, c) = device_subpath(&device, &suffix, &sandbox.schemas)?;
                    if let Some(tree) = sandbox.configs.get(&device) {
                        Ok(list_tree_keys(tree, &c, since, batch_size))
                    } else {
                        Ok(list_tree_keys(
                            &DataTree::new(schema),
                            &c,
                            since,
                            batch_size,
                        ))
                    }
                }
                None => {
                    let c = parse_data_path(path, sandbox.data.schema())?;
                    Ok(list_tree_keys(&sandbox.data, &c, since, batch_size))
                }
            }
        })
    }
    fn schema<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            if path == "/" {
                let children = b
                    .data
                    .schema()
                    .roots()
                    .into_iter()
                    .map(|r| format!("{}:{}", r.module(), r.name()))
                    .collect();
                return Ok(NodeDescription {
                    name: String::new(),
                    namespace: String::new(),
                    kind: NodeKind::Other,
                    type_yang: None,
                    keys: Vec::new(),
                    children,
                    presence: false,
                    config: true,
                });
            }
            match split_device_config_path(path)? {
                Some(DeviceConfigTarget::Root { device }) => {
                    let children = if let Some(dev_schema) = b.schemas.schema(&device) {
                        dev_schema
                            .roots()
                            .into_iter()
                            .map(|r| format!("{}:{}", r.module(), r.name()))
                            .collect()
                    } else {
                        Vec::new()
                    };
                    Ok(NodeDescription {
                        name: "config".to_owned(),
                        namespace: "http://tail-f.com/ns/ncs".to_owned(),
                        kind: NodeKind::Container,
                        type_yang: None,
                        keys: Vec::new(),
                        children,
                        presence: false,
                        config: true,
                    })
                }
                Some(DeviceConfigTarget::SubPath { device, suffix }) => {
                    let dev_schema = b
                        .schemas
                        .schema(&device)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema { device })?;
                    let n = resolve_schema_node(&dev_schema, &suffix)
                        .ok_or_else(|| path_error(path, "node missing from the schema"))?;
                    Ok(describe_schema_node(n))
                }
                None => {
                    let n = resolve_schema_node(b.data.schema(), path)
                        .ok_or_else(|| path_error(path, "node missing from the schema"))?;
                    Ok(describe_schema_node(n))
                }
            }
        })
    }
    fn schema_prefixes<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<BTreeMap<String, String>, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "sandbox unavailable"))?;
            let mut prefixes = schema_prefix_map(b.data.schema());
            if let Ok(Some(
                DeviceConfigTarget::Root { device } | DeviceConfigTarget::SubPath { device, .. },
            )) = split_device_config_path(path)
                && let Some(dev_schema) = b.schemas.schema(&device)
            {
                prefixes.extend(schema_prefix_map(&dev_schema));
            }
            Ok(prefixes)
        })
    }
    fn apply_template<'a>(
        &'a self,
        p: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(&p.name, "sandbox unavailable"))?;
            if b.read_only {
                return Err(path_error(&p.name, "read-only transaction"));
            }
            if b.operational_only {
                return Err(path_error(
                    &p.name,
                    "templates are not supported in operational transactions",
                ));
            }
            let known_flags = TEMPLATE_FLAG_UNSHARED | TEMPLATE_FLAG_SUPPRESS_ERRORS;
            if p.flags & !known_flags != 0 {
                return Err(path_error(
                    &p.name,
                    &format!("unsupported template flags: {:#x}", p.flags),
                ));
            }
            let unshared = (p.flags & TEMPLATE_FLAG_UNSHARED) != 0;
            let suppress_errors = (p.flags & TEMPLATE_FLAG_SUPPRESS_ERRORS) != 0;
            let t = {
                let templates = b
                    .templates
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match templates.resolve(&p.name) {
                    Some(found) => found,
                    None if suppress_errors => return Ok(()),
                    None => {
                        return Err(ServiceError::UnknownTemplate {
                            name: p.name.clone(),
                            known: templates.known_names_for(&p.name),
                        });
                    }
                }
            };
            // The context node of `Template.apply`: the service node unless the client names another.
            let path = match &p.context_path {
                Some(text) => {
                    let context_path = match parse_data_path(text, b.data.schema()) {
                        Ok(parsed) => parsed,
                        Err(_) if suppress_errors => return Ok(()),
                        Err(err) => return Err(err),
                    };
                    if b.data.obtain(&context_path).is_none() {
                        if suppress_errors {
                            return Ok(());
                        }
                        return Err(path_error(text, "context node not found"));
                    }
                    context_path
                }
                None => b.instance.clone(),
            };
            let xpath_prefixes = crate::nano::model::build_schema_prefixes(
                b.data.schema(),
                path.last_step().and_then(|s| s.module.as_deref()),
            );
            let mut current_vars = b.base_variables.clone();
            for (n, v) in &p.variables {
                match evaluate_template_variable(
                    &b.data,
                    &path,
                    &b.instance,
                    &xpath_prefixes,
                    &current_vars,
                    &p.name,
                    v,
                ) {
                    Ok(resolved) => {
                        current_vars.insert(n.clone(), resolved);
                    }
                    Err(_) if suppress_errors => return Ok(()),
                    Err(err) => return Err(err),
                }
            }
            let mut ctx = TemplateContext::new(&b.data, path, Arc::clone(&b.schemas))
                .with_configs(&b.configs)
                .with_limits(b.limits);
            if let Some(overlay) = &b.resource_overlay {
                ctx = ctx.with_resource_overlay(Arc::clone(overlay));
            }
            for (n, v) in &current_vars {
                ctx = ctx.with_variable(n, v);
            }
            let effects = match t.apply(&ctx) {
                Ok(eff) => eff,
                Err(_) if suppress_errors => return Ok(()),
                Err(e) => {
                    if matches!(e, crate::errors::TemplateError::ExpressionXPath { .. })
                        && let Some(ov) = &b.resource_overlay
                        && let Ok(mut guard) = ov.lock()
                        && let Some(rm_err) = guard.take_last_xpath_error()
                    {
                        return Err(ServiceError::ResourceManager(Box::new(rm_err)));
                    }
                    return Err(ServiceError::Template(Box::new(e)));
                }
            };
            if suppress_errors {
                let mut trial_configs = b.configs.clone();
                for effect in effects.effects() {
                    if !trial_configs.contains_key(&effect.device) {
                        let Some(schema) = b.schemas.schema(&effect.device) else {
                            return Ok(());
                        };
                        trial_configs.insert(effect.device.clone(), DataTree::new(schema));
                    }
                    let Some(cfg) = trial_configs.get_mut(&effect.device) else {
                        return Ok(());
                    };
                    if crate::memory::apply_effect(cfg, effect).is_err() {
                        return Ok(());
                    }
                }
            }
            effects_from_template(&mut b, effects, unshared)
        })
    }
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
    fn allocate_id<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
        requested: Option<u64>,
    ) -> FutureCallback<'a, Result<u64, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(pool, "sandbox unavailable"))?;
            if b.read_only || b.operational_only {
                return Err(ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "cannot allocate ID in a read-only or operational transaction"
                            .to_owned(),
                    },
                )));
            }
            let overlay = b.resource_overlay.as_ref().ok_or_else(|| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay not attached to transaction".to_owned(),
                    },
                ))
            })?;
            let owner =
                (!b.instance.is_root()).then(|| crate::memory::IdInstance::from_path(&b.instance));
            let mut guard = overlay.lock().map_err(|_| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay lock poisoned".to_owned(),
                    },
                ))
            })?;
            guard
                .allocate_id(owner.as_ref(), pool, key, requested)
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn read_id_allocation<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
    ) -> FutureCallback<'a, Result<Option<u64>, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(pool, "sandbox unavailable"))?;
            let overlay = b.resource_overlay.as_ref().ok_or_else(|| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay not attached to transaction".to_owned(),
                    },
                ))
            })?;
            let mut guard = overlay.lock().map_err(|_| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay lock poisoned".to_owned(),
                    },
                ))
            })?;
            guard
                .read_id(pool, key)
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn allocate_ip<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
        prefix_len: u8,
        requested: Option<&'a str>,
    ) -> FutureCallback<'a, Result<String, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(pool, "sandbox unavailable"))?;
            if b.read_only || b.operational_only {
                return Err(ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "cannot allocate IP in a read-only or operational transaction"
                            .to_owned(),
                    },
                )));
            }
            let overlay = b.resource_overlay.as_ref().ok_or_else(|| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay not attached to transaction".to_owned(),
                    },
                ))
            })?;
            let owner =
                (!b.instance.is_root()).then(|| crate::memory::IdInstance::from_path(&b.instance));
            let mut guard = overlay.lock().map_err(|_| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay lock poisoned".to_owned(),
                    },
                ))
            })?;
            guard
                .allocate_ip(owner.as_ref(), pool, key, prefix_len, requested)
                .map(|cidr| cidr.to_string())
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
    fn read_ip_allocation<'a>(
        &'a self,
        pool: &'a str,
        key: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(pool, "sandbox unavailable"))?;
            let overlay = b.resource_overlay.as_ref().ok_or_else(|| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay not attached to transaction".to_owned(),
                    },
                ))
            })?;
            let mut guard = overlay.lock().map_err(|_| {
                ServiceError::ResourceManager(Box::new(
                    crate::resource_manager::ResourceManagerError::Unavailable {
                        reason: "resource manager overlay lock poisoned".to_owned(),
                    },
                ))
            })?;
            guard
                .read_ip(pool, key)
                .map(|opt| opt.map(|cidr| cidr.to_string()))
                .map_err(|e| ServiceError::ResourceManager(Box::new(e)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CallbackContext, CallbackResult, ExternalCallbackError, ExternalServiceCallback,
        FutureCallback, Implementation, SandboxAccess, SandboxWrites, ServiceCallback,
        ServicePointRegistry, ServiceTransactionAccess,
    };
    use crate::memory::DevicesState;
    use crate::template::evaluation::{SchemasProvider, TemplateContext};
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, RwLock};

    const YANG_TEST: &str = r#"module servicepoint-test {
      yang-version 1.1;
      namespace "urn:servicepoint-test";
      prefix s;
      container conf {
        leaf mtu { type uint32; }
        list iface { key name; leaf name { type string; } leaf desc { type string; } }
      }
      container service { leaf aux { type string; } }
    }"#;

    struct SchemasTest(Arc<YangContext>);

    impl SchemasProvider for SchemasTest {
        fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
            (device == "r1").then(|| Arc::clone(&self.0))
        }
        fn profile(&self, device: &str) -> Option<String> {
            (device == "r1").then(|| "test".to_owned())
        }
        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    fn schema_test() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("invalid test schema : {e}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("schema compilation impossible : {e}")),
        )
    }

    fn tree_test(schema: &Arc<YangContext>, content: &str) -> DataTree {
        decoder_xml(schema, content.as_bytes(), &DecodingOptions::default())
            .unwrap_or_else(|e| panic!("invalid test data : {e}"))
    }

    struct EmptyCallback;

    impl ExternalServiceCallback for EmptyCallback {
        fn create(
            &self,
            _context: CallbackContext,
        ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
            Box::pin(async { Ok(CallbackResult::default()) })
        }
    }

    struct PropertiesCallback;

    impl ExternalServiceCallback for PropertiesCallback {
        fn create(
            &self,
            _context: CallbackContext,
        ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
            Box::pin(async {
                Ok(CallbackResult {
                    properties: vec![("k".to_owned(), "v".to_owned())],
                })
            })
        }
    }

    #[test]
    fn dry_run_does_not_change_properties_until_the_plan_is_committed() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap_or_else(|e| panic!("test runtime impossible: {e}"));
        let schema = schema_test();
        let adapter = Arc::new(super::ExternalCallbackAdapter::new(
            "p1",
            Arc::new(PropertiesCallback),
        ));
        let instance_path = DataPath::parse("/servicepoint-test:service")
            .unwrap_or_else(|e| panic!("invalid test path: {e}"));
        let id = crate::memory::IdInstance::from_path(&instance_path);
        let task_adapter = Arc::clone(&adapter);
        let task_schema = Arc::clone(&schema);
        runtime
            .block_on(async move {
                tokio::spawn(async move {
                    let data = tree_test(
                        &task_schema,
                        "<service xmlns=\"urn:servicepoint-test\"><aux>a</aux></service>",
                    );
                    let provider: Arc<dyn SchemasProvider> =
                        Arc::new(SchemasTest(Arc::clone(&task_schema)));
                    let context = TemplateContext::new(&data, instance_path, provider);
                    task_adapter.create(&context).map(|_| ())
                })
                .await
            })
            .unwrap_or_else(|e| panic!("join: {e}"))
            .unwrap_or_else(|e| panic!("create: {e}"));
        let committed = |a: &super::ExternalCallbackAdapter| {
            a.properties.lock().map(|p| p.len()).unwrap_or(usize::MAX)
        };
        // A dry run (compute without apply) leaves the committed properties alone...
        assert_eq!(committed(&adapter), 0);
        // ...the applied plan makes them definitive...
        adapter.instance_committed(&id, false);
        assert_eq!(committed(&adapter), 1);
        // ...and a deletion forgets them.
        adapter.instance_committed(&id, true);
        assert_eq!(committed(&adapter), 0);
    }

    struct Recording(Mutex<Vec<super::Properties>>);

    impl ExternalServiceCallback for Recording {
        fn create(
            &self,
            context: CallbackContext,
        ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
            if let Ok(mut seen) = self.0.lock() {
                seen.push(context.properties.clone());
            }
            Box::pin(async {
                Ok(CallbackResult {
                    properties: vec![("k".to_owned(), "v".to_owned())],
                })
            })
        }
    }

    /// Stands for the annex of the store: what a plan wrote is what the next run reads.
    #[derive(Default)]
    struct FakeStore(Mutex<BTreeMap<String, Vec<u8>>>);

    impl super::PropertiesSource for FakeStore {
        fn load(&self, instance: &str) -> Option<super::Properties> {
            let kept = self.0.lock().ok()?;
            super::decode_properties(kept.get(instance)?)
        }
    }

    #[test]
    fn properties_survive_a_restart_through_the_store() {
        let schema = schema_test();
        let store = Arc::new(FakeStore::default());
        let instance = DataPath::parse("/servicepoint-test:service")
            .unwrap_or_else(|e| panic!("invalid test path: {e}"));
        let id = crate::memory::IdInstance::from_path(&instance);
        // One "run" of the core: a fresh registry (nothing in memory), the same store.
        let run = |store: Arc<FakeStore>| {
            let recording = Arc::new(Recording(Mutex::new(Vec::new())));
            let registry = ServicePointRegistry::new();
            registry.set_properties_source(Arc::clone(&store) as _);
            let callback: Arc<dyn ExternalServiceCallback> = recording.clone();
            registry
                .record_external_callback("p1", callback)
                .unwrap_or_else(|e| panic!("record: {e}"));
            let (task_schema, task_path) = (Arc::clone(&schema), instance.clone());
            let implementation = registry
                .obtain("p1")
                .unwrap_or_else(|e| panic!("obtain: {e}"));
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .build()
                .unwrap_or_else(|e| panic!("test runtime impossible: {e}"));
            let effects = runtime
                .block_on(async move {
                    tokio::spawn(async move {
                        let data = tree_test(
                            &task_schema,
                            "<service xmlns=\"urn:servicepoint-test\"><aux>a</aux></service>",
                        );
                        let provider: Arc<dyn SchemasProvider> =
                            Arc::new(SchemasTest(Arc::clone(&task_schema)));
                        let context = TemplateContext::new(&data, task_path, provider);
                        match implementation {
                            Implementation::Callback(callback) => callback.create(&context),
                            Implementation::OnlyTemplate(_) => unreachable!("a callback"),
                        }
                    })
                    .await
                })
                .unwrap_or_else(|e| panic!("join: {e}"))
                .unwrap_or_else(|e| panic!("create: {e}"));
            let seen = recording.0.lock().map(|s| s.clone()).unwrap_or_default();
            (effects, seen, registry)
        };
        let (effects, seen, registry) = run(Arc::clone(&store));
        assert!(
            seen[0].is_empty(),
            "a new instance starts without properties"
        );
        let written = effects
            .properties()
            .cloned()
            .unwrap_or_else(|| panic!("the callback properties travel with the effects"));
        // The plan wrote them in the annex; the process stops.
        registry.notify_committed(Some("p1"), &id, false);
        if let Ok(mut kept) = store.0.lock() {
            kept.insert(id.text().to_owned(), super::encode_properties(&written));
        }
        drop(registry);
        // After the restart the callback receives what was kept.
        let (_, seen, _) = run(Arc::clone(&store));
        assert_eq!(seen[0], written);
    }

    #[test]
    fn properties_encoding_round_trips_and_rejects_garbage() {
        let properties = vec![
            ("clé".to_owned(), "é;=x".to_owned()),
            (String::new(), "v".to_owned()),
        ];
        let bytes = super::encode_properties(&properties);
        assert_eq!(super::decode_properties(&bytes), Some(properties));
        assert_eq!(super::decode_properties(&bytes[..bytes.len() - 1]), None);
        assert_eq!(super::decode_properties(&[0, 0, 0, 1]), None);
    }

    #[test]
    fn xpath_string_literal_variables_are_unquoted() {
        assert_eq!(super::variable_text("'pe0'"), "pe0");
        assert_eq!(super::variable_text("\"pe 0\""), "pe 0");
        assert_eq!(super::variable_text("42"), "42");
        assert_eq!(super::variable_text("'a'b'"), "'a'b'");
    }

    #[test]
    fn nso_key_syntax_is_converted_to_predicates() {
        let schema = schema_test();
        let convert = |text: &str| super::keypath_to_predicates(text, &schema).ok();
        assert_eq!(
            convert("/servicepoint-test:conf/iface{eth0}/desc").as_deref(),
            Some("/servicepoint-test:conf/iface[name=\"eth0\"]/desc")
        );
        assert_eq!(
            convert("/servicepoint-test:conf/iface{\"a b/c\"}").as_deref(),
            Some("/servicepoint-test:conf/iface[name=\"a b/c\"]")
        );
        // Predicate syntax and plain paths are untouched.
        assert_eq!(
            convert("/servicepoint-test:conf/iface[name='x']").as_deref(),
            Some("/servicepoint-test:conf/iface[name='x']")
        );
        assert!(convert("/servicepoint-test:conf/iface{a b}").is_none());
        let path = super::parse_data_path("/servicepoint-test:conf/iface{\"a b/c\"}/desc", &schema)
            .unwrap_or_else(|e| panic!("path: {e}"));
        assert_eq!(path.depth(), 3);
    }

    fn verify<T: Send + Sync>() {}

    #[test]
    fn types_shared_are_send_sync_and_registry_empty() {
        verify::<ServicePointRegistry>();
        verify::<Implementation>();
        verify::<Arc<dyn ServiceCallback>>();
        assert!(ServicePointRegistry::new().points().is_empty());
        assert!(format!("{:?}", ServicePointRegistry::new()).contains("RegistreServicePoint"));
        assert!(matches!(
            ServicePointRegistry::new().obtain("absent"),
            Err(crate::errors::ServiceError::UnknownServicePoint { .. })
        ));
    }

    #[test]
    fn registry_external_callback_registers_replaces_and_removes_without_breaking_other_points() {
        let registry = ServicePointRegistry::new();
        let first: Arc<dyn ExternalServiceCallback> = Arc::new(EmptyCallback);
        let second: Arc<dyn ExternalServiceCallback> = Arc::new(EmptyCallback);
        assert!(
            registry
                .record_external_callback("p1", Arc::clone(&first))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registry
                .obtain_external_callback("p1")
                .unwrap_or_else(|| Arc::new(EmptyCallback)),
            &first
        ));
        assert!(
            registry
                .record_external_callback("p1", Arc::clone(&second))
                .is_err()
        );
        assert!(
            registry
                .replace_external_callback("p1", Arc::clone(&second))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registry
                .obtain_external_callback("p1")
                .unwrap_or_else(|| Arc::new(EmptyCallback)),
            &second
        ));
        assert!(registry.remove_external_callback("p1").is_ok());
        assert!(registry.obtain_external_callback("p1").is_none());
        assert!(registry.remove_external_callback("p1").is_err());
        assert!(registry.record_external_callback("", second).is_err());
        assert_eq!(registry.points(), Vec::<String>::new());
    }

    #[test]
    fn sandbox_access_covers_data_device_and_bound_operations() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("runtime de test impossible : {e}"));
        let schema = schema_test();
        let data = tree_test(
            &schema,
            "<service xmlns=\"urn:servicepoint-test\"><aux>departure</aux></service>",
        );
        let config = tree_test(
            &schema,
            "<conf xmlns=\"urn:servicepoint-test\"><mtu>100</mtu></conf>",
        );
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let provider: Arc<dyn SchemasProvider> = Arc::new(SchemasTest(Arc::clone(&schema)));
        let context = TemplateContext::new(
            &data,
            DataPath::parse("/servicepoint-test:service")
                .unwrap_or_else(|e| panic!("invalid test path: {e}")),
            Arc::clone(&provider),
        )
        .with_configs(&configs);
        let sandbox = SandboxWrites::new(
            &context,
            Arc::new(RwLock::new(super::TemplateCatalog::default())),
        );
        let access = SandboxAccess {
            state: Arc::new(Mutex::new(sandbox)),
        };
        let callback_context = super::CallbackContext {
            point: "test".to_owned(),
            service_path: "/servicepoint-test:service".to_owned(),
            properties: vec![("secret".to_owned(), "valeur-privee".to_owned())],
            access: Arc::new(access.clone()),
            traceparent: Some("trace".to_owned()),
            timeout: None,
        };
        assert!(!format!("{callback_context:?}").contains("valeur-privee"));
        assert!(
            !format!(
                "{:?}",
                super::TemplateParameters {
                    name: "template".to_owned(),
                    variables: vec![("x".to_owned(), "secret".to_owned())],
                    context_path: None,
                    flags: 0,
                }
            )
            .contains("secret")
        );
        let modification_context = super::ChangeContext {
            point: "test".to_owned(),
            operation: super::OperationModification::Creation,
            service_path: "/servicepoint-test:service".to_owned(),
            properties: callback_context.properties.clone(),
            access: Arc::clone(&callback_context.access),
            traceparent: None,
            timeout: None,
        };
        assert!(!format!("{modification_context:?}").contains("valeur-privee"));
        runtime.block_on(async {
            let empty_callback = EmptyCallback;
            assert!(
                empty_callback
                    .pre_modification(modification_context.clone())
                    .await
                    .is_ok()
            );
            assert!(
                empty_callback
                    .post_modification(modification_context)
                    .await
                    .is_ok()
            );
            assert_eq!(
                access
                    .read("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("departure")
            );
            assert!(
                access
                    .exists("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                access
                    .write("/servicepoint-test:service/aux", "modified")
                    .await
                    .is_ok()
            );
            assert_eq!(
                access
                    .read("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("modified")
            );
            assert!(
                access
                    .delete("/servicepoint-test:service/aux")
                    .await
                    .is_ok()
            );
            assert!(
                !access
                    .exists("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(true)
            );
            assert!(
                access
                    .create("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .schema("/servicepoint-test:service/aux")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .list_keys("/servicepoint-test:conf/iface", None, 3)
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .apply_template(&super::TemplateParameters {
                        name: "absent".to_owned(),
                        variables: Vec::new(),
                        context_path: None,
                        flags: 0,
                    })
                    .await
                    .is_err()
            );

            assert_eq!(
                access
                    .read("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("100")
            );
            assert!(
                access
                    .write(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        "1500"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .exists("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                access
                    .create(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .create(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            let first_page = access
                .list_keys(
                    "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                    None,
                    1,
                )
                .await;
            assert!(
                first_page
                    .as_ref()
                    .is_ok_and(|batch| batch.keys.len() == 1 && batch.resumption.is_some())
            );
            let resumption = first_page.ok().and_then(|batch| batch.resumption);
            if let Some(key) = resumption {
                let next_page = access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&key),
                        1,
                    )
                    .await;
                assert!(
                    next_page
                        .is_ok_and(|batch| batch.keys.len() == 1 && batch.resumption.is_none())
                );
            }
            assert!(
                access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&["eth0".to_owned()]),
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .schema("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        None,
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(access.validate().await.is_ok());

            assert!(access.read("invalid path").await.is_err());
            assert!(
                access
                    .read("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
            assert!(
                access
                    .write(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        &"1".repeat(super::VALUE_LENGTH_MAX + 1)
                    )
                    .await
                    .is_err()
            );
            assert!(
                access
                    .read(&"/".repeat(super::PATH_LENGTH_MAX + 1))
                    .await
                    .is_err()
            );
            assert!(
                access
                    .schema("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
        });
    }

    fn simple_template(name: &str, value: &str) -> Arc<crate::template::Template> {
        let xml = format!(
            "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\">\
               <devices xmlns=\"http://tail-f.com/ns/ncs\">\
                 <device>\
                   <name>r1</name>\
                   <config>\
                     <conf xmlns=\"urn:servicepoint-test\">\
                       <mtu>{value}</mtu>\
                     </conf>\
                   </config>\
                 </device>\
               </devices>\
             </config-template>"
        );
        Arc::new(
            crate::template::Template::parse(name, &xml)
                .unwrap_or_else(|e| panic!("parse template {name}: {e}")),
        )
    }

    #[test]
    fn template_catalog_resolves_nso_names_collisions_escaping_and_removal() {
        let mut catalog = super::TemplateCatalog::default();
        catalog.insert_package("pkg-a", simple_template("mon-template", "1500"));
        catalog.insert_package("pkg-a", simple_template("sub/nested", "1501"));
        catalog.insert_package("pkg-a", simple_template("shared", "1502"));
        catalog.insert_package("pkg-b", simple_template("shared", "1503"));
        catalog.insert_package("p:1\\2", simple_template("escaped", "1504"));

        assert!(catalog.resolve("mon-template").is_some());
        assert!(catalog.resolve("pkg-a:mon-template").is_some());
        assert!(catalog.resolve("sub/nested").is_some());
        assert!(catalog.resolve("pkg-a:sub/nested").is_some());
        assert!(catalog.resolve("pkg-b:mon-template").is_none());

        // Ambiguous unqualified name is refused; qualified names disambiguate.
        assert!(catalog.resolve("shared").is_none());
        assert!(catalog.resolve("pkg-a:shared").is_some());
        assert!(catalog.resolve("pkg-b:shared").is_some());

        // Escaped package prefix resolves both escaped and unqualified (since unique).
        assert!(catalog.resolve("escaped").is_some());
        assert!(catalog.resolve(r"p\:1\\2:escaped").is_some());

        // Scoped known names when a known package prefix is used.
        assert_eq!(
            catalog.known_names_for("pkg-b:missing"),
            vec!["pkg-b:shared".to_owned()]
        );
        // Ambiguous unqualified name lists only its colliding qualified names.
        assert_eq!(
            catalog.known_names_for("shared"),
            vec!["pkg-a:shared".to_owned(), "pkg-b:shared".to_owned()]
        );

        // Removing pkg-b makes `shared` unambiguous again.
        catalog.remove_package("pkg-b");
        assert!(catalog.resolve("shared").is_some());
        assert!(catalog.resolve("pkg-b:shared").is_none());
    }

    #[test]
    fn template_catalog_omits_known_list_when_exceeding_cap_and_formats_unknown_error() {
        let mut catalog = super::TemplateCatalog::default();
        for i in 0..=crate::errors::UNKNOWN_TEMPLATE_KNOWN_MAX {
            catalog.insert_package("pkg-many", simple_template(&format!("tpl-{i:02}"), "1500"));
        }
        assert!(catalog.known_names_for("absent").is_empty());
        assert!(catalog.known_names_for("pkg-many:absent").is_empty());

        let short_err = crate::errors::ServiceError::UnknownTemplate {
            name: "missing".to_owned(),
            known: vec!["a".to_owned(), "b".to_owned()],
        };
        assert_eq!(short_err.error_code(), "TemplateInconnu");
        assert_eq!(
            short_err.to_string(),
            "unknown template 'missing' (known templates: a, b)"
        );

        let long_err = crate::errors::ServiceError::UnknownTemplate {
            name: "missing".to_owned(),
            known: Vec::new(),
        };
        assert_eq!(long_err.to_string(), "unknown template 'missing'");
    }

    #[test]
    fn sandbox_apply_template_reports_unknown_template_with_known_names() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("test runtime: {e}"));
        let schema = schema_test();
        let data = tree_test(
            &schema,
            "<service xmlns=\"urn:servicepoint-test\"><aux>x</aux></service>",
        );
        let config = tree_test(
            &schema,
            "<conf xmlns=\"urn:servicepoint-test\"><mtu>100</mtu></conf>",
        );
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let provider: Arc<dyn SchemasProvider> = Arc::new(SchemasTest(Arc::clone(&schema)));
        let context = TemplateContext::new(
            &data,
            DataPath::parse("/servicepoint-test:service").unwrap_or_else(|e| panic!("path: {e}")),
            Arc::clone(&provider),
        )
        .with_configs(&configs);

        let mut catalog = super::TemplateCatalog::default();
        catalog.insert_package("pkg-a", simple_template("mon-template", "1492"));
        let sandbox = SandboxWrites::new(&context, Arc::new(RwLock::new(catalog)));
        let access = SandboxAccess {
            state: Arc::new(Mutex::new(sandbox)),
        };

        runtime.block_on(async {
            let ok_params = super::TemplateParameters {
                name: "pkg-a:mon-template".to_owned(),
                variables: Vec::new(),
                context_path: None,
                flags: 0,
            };
            assert!(access.apply_template(&ok_params).await.is_ok());

            let miss_params = super::TemplateParameters {
                name: "not-there".to_owned(),
                variables: Vec::new(),
                context_path: None,
                flags: 0,
            };
            let err = access
                .apply_template(&miss_params)
                .await
                .expect_err("unknown template must fail");
            assert!(
                matches!(err, crate::errors::ServiceError::UnknownTemplate { .. }),
                "expected UnknownTemplate, got: {err:?}"
            );
            let text = err.to_string();
            assert!(
                text.contains("unknown template 'not-there'") && text.contains("mon-template"),
                "unexpected message: {text}"
            );
            assert!(
                !text.contains("service point"),
                "message must not say service point: {text}"
            );
        });
    }

    #[test]
    fn sandbox_inventory_prefixes_choice_and_read_only() {
        let ncs_yang = r#"
            module tailf-ncs {
                yang-version 1.1;
                namespace "http://tail-f.com/ns/ncs";
                prefix ncs;
                container devices {
                    list device {
                        key name;
                        leaf name { type string; }
                        leaf address { type string; }
                        leaf port { type uint16; }
                        container device-type {
                            choice protocol {
                                case netconf {
                                    container netconf {
                                        presence "netconf";
                                        leaf ned-id { type string; }
                                    }
                                }
                                case cli {
                                    container cli {
                                        presence "cli";
                                        leaf ned-id { type string; }
                                    }
                                }
                            }
                        }
                        container config { }
                    }
                }
            }
        "#;
        let dev_yang = r#"
            module dev-demo {
                yang-version 1.1;
                namespace "urn:dev-demo";
                prefix dd;
                container sys {
                    leaf hostname { type string; }
                }
            }
        "#;
        let server_schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(ncs_yang, FormatSource::Yang)
                .expect("ncs module")
                .compile()
                .expect("compile server schema"),
        );
        let dev_schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(dev_yang, FormatSource::Yang)
                .expect("dev module")
                .compile()
                .expect("compile dev schema"),
        );
        let server_data = tree_test(
            &server_schema,
            r#"<devices xmlns="http://tail-f.com/ns/ncs">
                <device>
                    <name>r1</name>
                    <address>127.0.0.1</address>
                    <port>830</port>
                    <device-type>
                        <netconf>
                            <ned-id>ned-a-nc-1.0:ned-a-nc-1.0</ned-id>
                        </netconf>
                    </device-type>
                </device>
            </devices>"#,
        );
        let dev_config = tree_test(
            &dev_schema,
            r#"<sys xmlns="urn:dev-demo"><hostname>r1-init</hostname></sys>"#,
        );
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), dev_config);
        let provider: Arc<dyn SchemasProvider> = Arc::new(SchemasTest(Arc::clone(&dev_schema)));

        let ro = super::create_read_only_sandbox(server_data, configs, provider);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));

        runtime.block_on(async {
            // Prefix-qualified inventory reads
            assert_eq!(
                ro.read("/ncs:devices/device{r1}/address")
                    .await
                    .expect("read address")
                    .as_deref(),
                Some("127.0.0.1")
            );
            assert_eq!(
                ro.read("/ncs:devices/device{r1}/device-type/netconf/ned-id")
                    .await
                    .expect("read netconf ned-id")
                    .as_deref(),
                Some("ned-a-nc-1.0:ned-a-nc-1.0")
            );
            // Unselected choice case returns None without error
            assert_eq!(
                ro.read("/ncs:devices/device{r1}/device-type/cli/ned-id")
                    .await
                    .expect("read unselected cli ned-id"),
                None
            );
            // Device list keys
            let keys = ro
                .list_keys("/ncs:devices/device", None, 10)
                .await
                .expect("list device keys");
            assert_eq!(keys.keys, vec![vec!["r1".to_owned()]]);
            // Device config read through /ncs:devices/device{r1}/config/...
            assert_eq!(
                ro.read("/ncs:devices/device{r1}/config/dd:sys/hostname")
                    .await
                    .expect("read device config hostname")
                    .as_deref(),
                Some("r1-init")
            );
            // Schema of config returns device root schema nodes
            let cfg_desc = ro
                .schema("/ncs:devices/device{r1}/config")
                .await
                .expect("config schema");
            assert!(
                cfg_desc.children.iter().any(|c| c == "dev-demo:sys"),
                "expected dev-demo:sys in {:?}",
                cfg_desc.children
            );
            // Choice and case schemas are resolvable
            let choice_desc = ro
                .schema("/tailf-ncs:devices/device/device-type/protocol")
                .await
                .expect("choice schema");
            assert_eq!(choice_desc.kind, super::NodeKind::Other);
            assert_eq!(choice_desc.type_yang.as_deref(), Some("choice"));
            assert!(choice_desc.children.iter().any(|c| c == "netconf"));
            assert!(choice_desc.children.iter().any(|c| c == "cli"));
            // Prefixes include both server and device prefixes under config
            let prefixes = ro
                .schema_prefixes("/ncs:devices/device{r1}/config")
                .await
                .expect("schema prefixes");
            assert_eq!(prefixes.get("ncs").map(String::as_str), Some("tailf-ncs"));
            assert_eq!(prefixes.get("dd").map(String::as_str), Some("dev-demo"));
            // Read-only sandbox rejects mutations
            assert!(
                ro.write("/ncs:devices/device{r1}/config/dd:sys/hostname", "x")
                    .await
                    .is_err()
            );
            assert!(ro.create("/ncs:devices/device{r2}").await.is_err());
            assert!(ro.delete("/ncs:devices/device{r1}/address").await.is_err());
            assert!(
                ro.apply_template(&super::TemplateParameters {
                    name: "any".to_owned(),
                    variables: Vec::new(),
                    context_path: None,
                    flags: 0,
                })
                .await
                .is_err()
            );
        });
    }

    #[test]
    fn operational_sandbox_and_escape_helpers_behave_securely() {
        // CARB-09: escaped quotes and backslashes in device key extraction.
        assert_eq!(
            super::extract_device_key(r#"[name="pe\"0\\a"]"#).as_deref(),
            Some(r#"pe"0\a"#)
        );
        assert_eq!(
            super::extract_device_key(r#"{"pe\"1\\b"}"#).as_deref(),
            Some(r#"pe"1\b"#)
        );

        // CARB-07: XPath concat(...) and string expressions in template variables.
        let Ok(empty_ctx) = ContextBuilder::new().compile() else {
            panic!("empty schema");
        };
        let empty_tree = DataTree::new(Arc::new(empty_ctx));
        let eval_concat = super::evaluate_template_variable(
            &empty_tree,
            &DataPath::root(),
            &DataPath::root(),
            &nos_data::xpath::Prefixes::new(),
            &BTreeMap::new(),
            "tpl",
            r#"concat('a', "'", 'b"c')"#,
        );
        assert_eq!(eval_concat.ok().as_deref(), Some("a'b\"c"));

        // SVC-02: operational sandbox rejects config=true writes (even with predicates) and allows config=false writes.
        let Ok(srv_ctx) = ContextBuilder::new()
            .add_module_text(
                r#"module op-test {
                    yang-version 1.1;
                    namespace "urn:op-test";
                    prefix ot;
                    list item {
                        key id;
                        leaf id { type string; }
                        leaf cfg-leaf { type string; }
                        leaf state-leaf { type string; config false; }
                    }
                }"#,
                FormatSource::Yang,
            )
            .and_then(ContextBuilder::compile)
        else {
            panic!("op-test schema");
        };
        let srv_schema = Arc::new(srv_ctx);
        let mut srv_data = DataTree::new(Arc::clone(&srv_schema));
        if let Ok(p) = DataPath::parse("/op-test:item[id='k1']/cfg-leaf") {
            assert!(srv_data.define_text(&p, "init").is_ok());
        }
        let provider: Arc<dyn SchemasProvider> = Arc::new(SchemasTest(Arc::clone(&srv_schema)));
        let (op_access, _drain) =
            super::create_operational_sandbox(srv_data, DevicesState::new(), provider);
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            panic!("tokio runtime");
        };
        rt.block_on(async {
            // Reading config leaf in operational sandbox remains allowed.
            assert_eq!(
                op_access
                    .read("/op-test:item{k1}/cfg-leaf")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("init")
            );
            // Writing config=true leaf (both {k1} and [id='k1']) MUST be rejected!
            assert!(
                op_access
                    .write("/op-test:item{k1}/cfg-leaf", "bad")
                    .await
                    .is_err()
            );
            assert!(
                op_access
                    .write("/op-test:item[id='k1']/cfg-leaf", "bad")
                    .await
                    .is_err()
            );
            // Writing config=false leaf succeeds!
            assert!(
                op_access
                    .write("/op-test:item{k1}/state-leaf", "oper-ok")
                    .await
                    .is_ok()
            );
            assert_eq!(
                op_access
                    .read("/op-test:item{k1}/state-leaf")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("oper-ok")
            );
        });
    }
}
