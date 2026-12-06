//! Minimal loading of an NSO package from a folder (contract of WP301).
//!
//! An NSO package is a folder whose name is the package name and which contains
//! `package-meta-data.xml` at its root (`NSO-PKG-STRUCTURE-01`, `-02`). J3 only reads:
//!
//! - the descriptor: `name`, `package-version`, `required-package/name`, `component/name`,
//!   `component/application/python-class-name`;
//! - the YANG source models `src/yang/*.yang` (the compiled files `load-dir/*.fxs` are
//!   ignored);
//! - the templates: all the `*.xml` of `templates/` and of its subfolders.
//!
//! Python components are read but never executed in J3 ([`PackageComponent::run`] always
//! returns `false`). The `.tar` / `.tar.gz` archives are out of J3. The loader
//! writes nothing to disk, opens no connection and starts no process.
//!
//! **J6 (WP601)**: the second half of this file (after `resolve_template_names` and
//! `template_content`) adds the full loader: [`Loader`], [`ConfigLoader`],
//! [`PackageSet`], [`PackageState`], [`ReloadReport`]... The J3 functions do not change.
//!
//! ```no_run
//! use std::path::Path;
//! use nos_compat::loader::{load_folder, resolve_template_names};
//! # fn main() -> Result<(), nos_compat::errors::CompatError> {
//! let packages = load_folder(Path::new("/var/ncs/packages"))?;
//! for (name, template) in resolve_template_names(&packages) {
//!     println!("{name} -> {}", template.file().display());
//! }
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use quick_xml::Reader;
use quick_xml::events::Event;

use crate::errors::CompatError;

/// Name of the descriptor file, at the root of the package.
pub const DESCRIPTOR_FILE: &str = "package-meta-data.xml";

/// Templates folder, under the package root.
pub const TEMPLATES_FOLDER: &str = "templates";

/// Source YANG models folder, under the package root.
pub const YANG_FOLDER: &str = "src/yang";

/// An XML template of a package.
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::loader::PackageTemplate;
///
/// let t = PackageTemplate::new("l3vpn/pe", PathBuf::from("/p/l3vpn/templates/l3vpn/pe.xml"));
/// assert_eq!(t.name(), "l3vpn/pe");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageTemplate {
    /// Path relative to `templates/`, without `.xml`, separator `/`.
    name: String,
    /// The file, built from the folder given at loading.
    file: PathBuf,
}

impl PackageTemplate {
    /// Builds a template, without any check or disk access.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::PackageTemplate;
    ///
    /// let t = PackageTemplate::new("a", PathBuf::from("a.xml"));
    /// assert_eq!(t.file().to_str(), Some("a.xml"));
    /// ```
    pub fn new(name: &str, file: PathBuf) -> PackageTemplate {
        PackageTemplate {
            name: name.to_owned(),
            file,
        }
    }

    /// Template name: path relative to `templates/`, without `.xml`, separator `/`.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::PackageTemplate;
    ///
    /// assert_eq!(PackageTemplate::new("a/b", PathBuf::new()).name(), "a/b");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The template file.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::PackageTemplate;
    ///
    /// assert!(PackageTemplate::new("a", PathBuf::from("x.xml")).file().ends_with("x.xml"));
    /// ```
    pub fn file(&self) -> &Path {
        &self.file
    }
}

/// Kind of a package component.
///
/// ```
/// use nos_compat::loader::ComponentKind;
///
/// assert_ne!(ComponentKind::Python, ComponentKind::Other);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComponentKind {
    /// `component/application/python-class-name` present.
    Python,
    /// Any other component (Java, NED, upgrade...), read but ignored.
    Other,
}

/// A component declared by the descriptor.
///
/// ```
/// use nos_compat::loader::{PackageComponent, ComponentKind};
///
/// let c = PackageComponent::new("main", ComponentKind::Python, Some("l3vpn.Main"));
/// assert!(!c.run());
/// assert_eq!(c.python_class(), Some("l3vpn.Main"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageComponent {
    /// Component name.
    name: String,
    /// Kind.
    kind: ComponentKind,
    /// Python class, for a Python component.
    python_class: Option<String>,
}

impl PackageComponent {
    /// Builds a component, without any check.
    ///
    /// ```
    /// use nos_compat::loader::{PackageComponent, ComponentKind};
    ///
    /// let c = PackageComponent::new("c", ComponentKind::Other, None);
    /// assert_eq!(c.kind(), ComponentKind::Other);
    /// ```
    pub fn new(name: &str, kind: ComponentKind, python_class: Option<&str>) -> PackageComponent {
        PackageComponent {
            name: name.to_owned(),
            kind,
            python_class: python_class.map(str::to_owned),
        }
    }

    /// Component name.
    ///
    /// ```
    /// use nos_compat::loader::{PackageComponent, ComponentKind};
    ///
    /// assert_eq!(PackageComponent::new("c", ComponentKind::Other, None).name(), "c");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Component kind.
    ///
    /// ```
    /// use nos_compat::loader::{PackageComponent, ComponentKind};
    ///
    /// let c = PackageComponent::new("c", ComponentKind::Python, Some("m.C"));
    /// assert_eq!(c.kind(), ComponentKind::Python);
    /// ```
    pub fn kind(&self) -> ComponentKind {
        self.kind
    }

    /// Python class (`python-class-name`) of a Python component, `None` otherwise.
    ///
    /// ```
    /// use nos_compat::loader::{PackageComponent, ComponentKind};
    ///
    /// assert_eq!(PackageComponent::new("c", ComponentKind::Other, None).python_class(), None);
    /// ```
    pub fn python_class(&self) -> Option<&str> {
        self.python_class.as_deref()
    }

    /// Is the component executed? Always `false` in J3 (no interpreter before J6).
    ///
    /// ```
    /// use nos_compat::loader::{PackageComponent, ComponentKind};
    ///
    /// assert!(!PackageComponent::new("c", ComponentKind::Python, None).run());
    /// ```
    pub fn run(&self) -> bool {
        false
    }
}

/// A NSO package read from a folder.
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::loader::Package;
///
/// let p = Package::new("l3vpn", Some("1.0"), PathBuf::from("/p/l3vpn"), vec!["outils".to_owned()],
///     Vec::new(), Vec::new(), Vec::new());
/// assert_eq!(p.name(), "l3vpn");
/// assert_eq!(p.dependencies(), ["outils".to_owned()]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    /// Folder name.
    name: String,
    /// `package-version`.
    version: Option<String>,
    /// The folder as given at loading.
    folder: PathBuf,
    /// Names of the `required-package`, in descriptor order, without duplicates.
    dependencies: Vec<String>,
    /// `src/yang/*.yang` files, sorted by file name.
    yang_models: Vec<PathBuf>,
    /// Templates, sorted by name.
    templates: Vec<PackageTemplate>,
    /// Components, in descriptor order.
    components: Vec<PackageComponent>,
}

impl Package {
    /// Builds a package by hand, without any check (neither disk
    /// nor name validity). Useful for `sort` and `resolve_template_names` in tests.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::from("a"), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.version(), None);
    /// ```
    pub fn new(
        name: &str,
        version: Option<&str>,
        folder: PathBuf,
        dependencies: Vec<String>,
        yang_models: Vec<PathBuf>,
        templates: Vec<PackageTemplate>,
        components: Vec<PackageComponent>,
    ) -> Package {
        Package {
            name: name.to_owned(),
            version: version.map(str::to_owned),
            folder,
            dependencies,
            yang_models,
            templates,
            components,
        }
    }

    /// Package name from `package-meta-data.xml`; the folder name may differ.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.name(), "a");
    /// ```
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `package-version` of the descriptor, `None` if absent (the text is not checked in J3).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", Some("2.1"), PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert_eq!(p.version(), Some("2.1"));
    /// ```
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The package folder, as given to `do_load`.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::from("/x/a"), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.folder().ends_with("a"));
    /// ```
    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Names of the required packages (`required-package/name`), in descriptor order; a
    /// repeated name is kept only once (first occurrence).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.dependencies().is_empty());
    /// ```
    pub fn dependencies(&self) -> &[String] {
        &self.dependencies
    }

    /// The `src/yang/*.yang` files of the package (no subfolder), sorted by file name.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.yang_models().is_empty());
    /// ```
    pub fn yang_models(&self) -> &[PathBuf] {
        &self.yang_models
    }

    /// The package templates, sorted by name (byte order).
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.templates().is_empty());
    /// ```
    pub fn templates(&self) -> &[PackageTemplate] {
        &self.templates
    }

    /// The components of the descriptor, in text order.
    ///
    /// ```
    /// use std::path::PathBuf;
    /// use nos_compat::loader::Package;
    ///
    /// let p = Package::new("a", None, PathBuf::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    /// assert!(p.components().is_empty());
    /// ```
    pub fn components(&self) -> &[PackageComponent] {
        &self.components
    }

    /// Loads the package from the given folder. The package name is the last
    /// element of the path as given (see the WP301 proposal, §4). Rules and
    /// errors: `MissingPackage` (not a folder), `InvalidPackageName`, `InvalidDescriptor` (absent, malformed, without `name`,
    /// root other than `ncs-package`, `DOCTYPE`, more than 1 MiB), `LinkOutOfPackage`, `Io`. No write.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::loader::Package;
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// let p = Package::do_load(Path::new("/var/ncs/packages/example-service"))?;
    /// println!("{} {:?}", p.name(), p.version());
    /// # Ok(()) }
    /// ```
    pub fn do_load(folder: &Path) -> Result<Package, CompatError> {
        let metadata = match fs::metadata(folder) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(CompatError::MissingPackage {
                    folder: folder.to_path_buf(),
                });
            }
            Err(error) => return Err(io_error(folder, error)),
        };
        if !metadata.is_dir() {
            return Err(CompatError::MissingPackage {
                folder: folder.to_path_buf(),
            });
        }
        let folder_name = folder
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();

        let root = fs::canonicalize(folder).map_err(|e| io_error(folder, e))?;
        let descriptor = folder.join(DESCRIPTOR_FILE);
        let templates_dir = folder.join(TEMPLATES_FOLDER);
        let source_dir = folder.join("src");
        let yang_dir = folder.join(YANG_FOLDER);

        // All targets are checked before interpreting the
        // descriptor: this is the error order fixed by WP301 §4.2.
        verify_link(&root, &descriptor)?;
        verify_tree(&root, &templates_dir, true)?;
        verify_link(&root, &source_dir)?;
        verify_tree(&root, &yang_dir, false)?;

        let metadata_descriptor = match fs::metadata(&descriptor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(descriptor_error(&descriptor, None, None, "file missing"));
            }
            Err(error) => return Err(io_error(&descriptor, error)),
        };
        if !metadata_descriptor.is_file() {
            return Err(CompatError::NonOrdinaryFile {
                file: descriptor.clone(),
            });
        }

        let mut content = Vec::new();
        let file = match fs::File::open(&descriptor) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(descriptor_error(&descriptor, None, None, "file missing"));
            }
            Err(e) => return Err(io_error(&descriptor, e)),
        };
        std::io::Read::take(file, 1024 * 1024 + 1)
            .read_to_end(&mut content)
            .map_err(|e| io_error(&descriptor, e))?;
        if content.len() > 1024 * 1024 {
            return Err(descriptor_error(
                &descriptor,
                None,
                None,
                "size greater than 1 MiB",
            ));
        }
        let text = std::str::from_utf8(&content).map_err(|e| {
            let (line, column) = text_position(&content, e.valid_up_to());
            descriptor_error(
                &descriptor,
                Some(line),
                Some(column),
                "text that is not UTF-8",
            )
        })?;
        let meta = parse_descriptor(text, &descriptor)?;
        let name = meta
            .name
            .clone()
            .ok_or_else(|| CompatError::InvalidDescriptor {
                file: descriptor.clone(),
                line: None,
                column: None,
                reason: "package name is missing".to_owned(),
            })?;
        if name.is_empty() || name.len() > 128 {
            return Err(CompatError::InvalidPackageName { name });
        }
        if !valid_package_name(&name) {
            tracing::warn!(package = %name, "package name contains characters outside the compatibility alphabet");
        }
        if folder_name != name {
            tracing::warn!(folder = %folder_name, package = %name, "package folder name differs from metadata name");
        }
        let yang_models = list_files(&yang_dir, false)?;
        let templates = list_files(&templates_dir, true)?
            .into_iter()
            .filter_map(|file| {
                let relative = file.strip_prefix(&templates_dir).ok()?;
                let text = relative.to_str()?;
                let without_extension = text.strip_suffix(".xml")?;
                if without_extension.is_empty() {
                    return None;
                }
                Some(PackageTemplate::new(
                    &without_extension.replace(std::path::MAIN_SEPARATOR, "/"),
                    file,
                ))
            })
            .collect::<Vec<_>>();
        let mut templates = templates;
        templates.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));

        Ok(Package::new(
            &name,
            meta.version.as_deref(),
            folder.to_path_buf(),
            meta.dependencies,
            yang_models,
            templates,
            meta.components,
        ))
    }
}

/// Loads each subfolder of `folder` that contains `package-meta-data.xml`, then orders them
/// with [`sort`]. Files and subfolders without a descriptor are ignored.
///
/// Errors: `MissingPackage` (the folder does not
/// exist), those of [`Package::do_load`], those of [`sort`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::loader::load_folder;
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let packages = load_folder(Path::new("/var/ncs/packages"))?;
/// println!("{} packages", packages.len());
/// # Ok(()) }
/// ```
pub fn load_folder(folder: &Path) -> Result<Vec<Package>, CompatError> {
    let entries = sub_folders_packages(folder)?;
    let mut packages = Vec::with_capacity(entries.len());
    for entry in entries {
        packages.push(Package::do_load(&entry)?);
    }
    sort(packages)
}

/// Result of [`load_folder_tolerant`]: the healthy packages and those that were discarded.
///
/// ```
/// use nos_compat::loader::LoadingResult;
///
/// let r = LoadingResult { packages: Vec::new(), discarded: Vec::new() };
/// assert!(r.discarded.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadingResult {
    /// Loaded packages, ordered as by [`sort`].
    pub packages: Vec<Package>,
    /// Discarded packages: (folder name, error), in the order they were discarded.
    pub discarded: Vec<(String, CompatError)>,
}

/// Like [`load_folder`], but a failing package is discarded and reported instead of
/// stopping the loading. Procedure: subfolders in name order; [`Package::do_load`] one by one
/// (an error discards that package alone); [`sort`]; on `MissingDependency` the designated package
/// is removed, on `DependencyCycle` all packages of the cycle are removed, then `sort` is
/// called again until success. Only `MissingPackage` (the folder itself) is an error.
///
/// ```no_run
/// use std::path::Path;
/// use nos_compat::loader::load_folder_tolerant;
/// # fn main() -> Result<(), nos_compat::errors::CompatError> {
/// let r = load_folder_tolerant(Path::new("/var/ncs/packages"))?;
/// for (name, error) in &r.discarded {
///     eprintln!("package {name} rejected: {error}");
/// }
/// # Ok(()) }
/// ```
pub fn load_folder_tolerant(folder: &Path) -> Result<LoadingResult, CompatError> {
    let entries = sub_folders_packages(folder)?;
    let mut packages = Vec::new();
    let mut discarded = Vec::new();
    for entry in entries {
        match Package::do_load(&entry) {
            Ok(package) => packages.push(package),
            Err(error) => discarded.push((path_name(&entry), error)),
        }
    }
    loop {
        match sort(packages.clone()) {
            Ok(ordered) => {
                return Ok(LoadingResult {
                    packages: ordered,
                    discarded,
                });
            }
            Err(CompatError::MissingDependency { package, required }) => {
                if let Some(index) = packages.iter().position(|p| p.name == package) {
                    let removes = packages.remove(index);
                    discarded.push((
                        removes.name,
                        CompatError::MissingDependency { package, required },
                    ));
                } else {
                    return Err(CompatError::MissingDependency {
                        package,
                        required: String::new(),
                    });
                }
            }
            Err(CompatError::DuplicatePackage { name }) => {
                let mut duplicate_indices = packages
                    .iter()
                    .enumerate()
                    .filter_map(|(index, package)| (package.name == name).then_some(index));
                let _first = duplicate_indices.next();
                if let Some(index) = duplicate_indices.next() {
                    let duplicate = packages.remove(index);
                    discarded.push((
                        path_name(duplicate.folder()),
                        CompatError::DuplicatePackage { name },
                    ));
                } else {
                    return Err(CompatError::DuplicatePackage { name });
                }
            }
            Err(CompatError::DependencyCycle { packages: cycle }) => {
                let set: HashSet<String> = cycle.iter().cloned().collect();
                let mut guards = Vec::new();
                for package in packages.drain(..) {
                    if set.contains(&package.name) {
                        discarded.push((
                            package.name.clone(),
                            CompatError::DependencyCycle {
                                packages: cycle.clone(),
                            },
                        ));
                    } else {
                        guards.push(package);
                    }
                }
                packages = guards;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Orders the packages: a package comes after all those it requires; at each
/// step, among the ready packages, the smallest name (byte order) goes first.
///
/// Errors, in this order: `DuplicatePackage`, `MissingDependency`, `DependencyCycle`.
///
/// ```no_run
/// use nos_compat::loader::{sort, Package};
/// # fn example(packages: Vec<Package>) -> Result<(), nos_compat::errors::CompatError> {
/// let order: Vec<String> = sort(packages)?.iter().map(|p| p.name().to_owned()).collect();
/// println!("{order:?}");
/// # Ok(()) }
/// ```
pub fn sort(packages: Vec<Package>) -> Result<Vec<Package>, CompatError> {
    let mut by_name = BTreeMap::new();
    for package in packages {
        if by_name.contains_key(&package.name) {
            return Err(CompatError::DuplicatePackage { name: package.name });
        }
        by_name.insert(package.name.clone(), package);
    }
    for package in by_name.values() {
        for required in &package.dependencies {
            if !by_name.contains_key(required) {
                return Err(CompatError::MissingDependency {
                    package: package.name.clone(),
                    required: required.clone(),
                });
            }
        }
    }
    let mut remaining_entries: BTreeSet<String> = by_name.keys().cloned().collect();
    let mut places = HashSet::new();
    let mut outcome = Vec::with_capacity(by_name.len());
    while !remaining_entries.is_empty() {
        let ready = remaining_entries
            .iter()
            .find(|name| {
                by_name
                    .get(*name)
                    .is_some_and(|p| p.dependencies.iter().all(|d| places.contains(d)))
            })
            .cloned();
        match ready {
            Some(name) => {
                remaining_entries.remove(&name);
                places.insert(name.clone());
                if let Some(package) = by_name.remove(&name) {
                    outcome.push(package);
                }
            }
            None => {
                return Err(CompatError::DependencyCycle {
                    packages: find_cycle(&remaining_entries, &by_name),
                });
            }
        }
    }
    Ok(outcome)
}

/// Names of the templates of all packages (`NSO-TEMPLATE-STRUCTURE-05`): the simple name (path
/// without `.xml`) when a single package defines it; `<package>:<path>` for **each** of the
/// packages that define it when there are several (the simple name
/// disappears). In the prefix, `:` and `\` are preceded by `\`.
///
/// ```no_run
/// use nos_compat::loader::{resolve_template_names, Package};
/// # fn example(packages: &[Package]) {
/// let names = resolve_template_names(packages);
/// println!("{:?}", names.keys().collect::<Vec<_>>());
/// # }
/// ```
pub fn resolve_template_names(packages: &[Package]) -> BTreeMap<String, PackageTemplate> {
    let mut definitions: BTreeMap<String, Vec<(&Package, &PackageTemplate)>> = BTreeMap::new();
    for package in packages {
        for template in &package.templates {
            definitions
                .entry(template.name.clone())
                .or_default()
                .push((package, template));
        }
    }
    let mut outcome = BTreeMap::new();
    for (name, templates) in definitions {
        if templates.len() == 1 {
            if let Some((_, template)) = templates.first() {
                outcome.insert(name, (*template).clone());
            }
        } else {
            for (package, template) in templates {
                let path_prefix = package.name.replace('\\', "\\\\").replace(':', "\\:");
                outcome.insert(format!("{path_prefix}:{name}"), template.clone());
            }
        }
    }
    outcome
}

/// Reads the content of a template (UTF-8 text). Error
/// `Io` if the file is unreadable or is not UTF-8.
///
/// ```no_run
/// use nos_compat::loader::{template_content, PackageTemplate};
/// # fn example(t: &PackageTemplate) -> Result<(), nos_compat::errors::CompatError> {
/// let xml = template_content(t)?;
/// assert!(xml.contains("<config-template"));
/// # Ok(()) }
/// ```
pub fn template_content(template: &PackageTemplate) -> Result<String, CompatError> {
    fs::read_to_string(&template.file).map_err(|e| io_error(&template.file, e))
}

struct MetaDescriptor {
    name: Option<String>,
    version: Option<String>,
    dependencies: Vec<String>,
    components: Vec<PackageComponent>,
}

fn io_error(path: &Path, error: std::io::Error) -> CompatError {
    CompatError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

fn descriptor_error(
    file: &Path,
    line: Option<u32>,
    column: Option<u32>,
    reason: &str,
) -> CompatError {
    CompatError::InvalidDescriptor {
        file: file.to_path_buf(),
        line,
        column,
        reason: reason.to_owned(),
    }
}

fn valid_package_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn path_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

fn sub_folders_packages(folder: &Path) -> Result<Vec<PathBuf>, CompatError> {
    let meta = fs::metadata(folder).map_err(|_| CompatError::MissingPackage {
        folder: folder.to_path_buf(),
    })?;
    if !meta.is_dir() {
        return Err(CompatError::MissingPackage {
            folder: folder.to_path_buf(),
        });
    }
    let mut outcome = Vec::new();
    for entry in fs::read_dir(folder).map_err(|e| io_error(folder, e))? {
        let entry = entry.map_err(|e| io_error(folder, e))?;
        let path = entry.path();
        if fs::metadata(&path).is_ok_and(|m| m.is_dir()) && path.join(DESCRIPTOR_FILE).exists() {
            if outcome.len() >= 10_000 {
                return Err(CompatError::LimitExceeded {
                    file: path,
                    limit: "fichiers-paquet".to_owned(),
                    maximum: 10_000,
                });
            }
            outcome.push(path);
        }
    }
    outcome.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .as_encoded_bytes()
            .cmp(b.file_name().unwrap_or_default().as_encoded_bytes())
    });
    Ok(outcome)
}

fn verify_link(root: &Path, path: &Path) -> Result<(), CompatError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(path, e)),
    };
    if metadata.file_type().is_symlink() {
        let target = fs::canonicalize(path).map_err(|e| io_error(path, e))?;
        if !target.starts_with(root) {
            return Err(CompatError::LinkOutOfPackage {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(())
}

fn verify_tree(root: &Path, folder: &Path, recursive: bool) -> Result<(), CompatError> {
    verify_link(root, folder)?;
    let metadata = match fs::metadata(folder) {
        Ok(m) if m.is_dir() => m,
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_error(folder, e)),
    };
    let _ = metadata;
    let mut entries = fs::read_dir(folder)
        .map_err(|e| io_error(folder, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_error(folder, e))?;
    entries.sort_by(|a, b| {
        a.file_name()
            .as_encoded_bytes()
            .cmp(b.file_name().as_encoded_bytes())
    });
    for entry in entries {
        let path = entry.path();
        verify_link(root, &path)?;
        let link = fs::symlink_metadata(&path)
            .map_err(|e| io_error(&path, e))?
            .file_type()
            .is_symlink();
        if recursive && !link && fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            verify_tree(root, &path, recursive)?;
        }
    }
    Ok(())
}

fn list_files(folder: &Path, recursive: bool) -> Result<Vec<PathBuf>, CompatError> {
    let metadata = match fs::metadata(folder) {
        Ok(m) if m.is_dir() => m,
        Ok(_) => return Ok(Vec::new()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_error(folder, e)),
    };
    let _ = metadata;
    let mut outcome = Vec::new();
    let mut entries = fs::read_dir(folder)
        .map_err(|e| io_error(folder, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_error(folder, e))?;
    entries.sort_by(|a, b| {
        a.file_name()
            .as_encoded_bytes()
            .cmp(b.file_name().as_encoded_bytes())
    });
    for entry in entries {
        let path = entry.path();
        let sm = fs::symlink_metadata(&path).map_err(|e| io_error(&path, e))?;
        let is_link = sm.file_type().is_symlink();
        let m = fs::metadata(&path).map_err(|e| io_error(&path, e))?;
        if recursive && m.is_dir() && !is_link {
            outcome.extend(list_files(&path, true)?);
        } else if m.is_file() {
            outcome.push(path);
        }
    }
    outcome.retain(|p| {
        if recursive {
            p.extension().is_some_and(|e| e == "xml") && p.file_name().is_some_and(|n| n != ".xml")
        } else {
            p.extension().is_some_and(|e| e == "yang")
        }
    });
    outcome.sort_by(|a, b| {
        a.file_name()
            .unwrap_or_default()
            .as_encoded_bytes()
            .cmp(b.file_name().unwrap_or_default().as_encoded_bytes())
    });
    Ok(outcome)
}

fn text_position(text: &[u8], offset: usize) -> (u32, u32) {
    let path_prefix = String::from_utf8_lossy(&text[..offset.min(text.len())]);
    let line = path_prefix.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let column = path_prefix
        .rsplit('\n')
        .next()
        .unwrap_or("")
        .chars()
        .count() as u32
        + 1;
    (line, column)
}

fn text_end_position(text: &str) -> (u32, u32) {
    let (line, colonne_apres) = text_position(text.as_bytes(), text.len());
    (line, colonne_apres.saturating_sub(1).max(1))
}

fn parse_descriptor(text: &str, file: &Path) -> Result<MetaDescriptor, CompatError> {
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(false);
    let mut stack: Vec<String> = Vec::new();
    let mut root_name = None;
    let mut in_name = false;
    let mut version = None;
    let mut name = None;
    let mut dependencies = Vec::new();
    let mut components: Vec<PackageComponent> = Vec::new();
    let mut current_text = String::new();
    let mut text_target: Option<Vec<String>> = None;
    loop {
        let offset = reader.buffer_position() as usize;
        let event = match reader.read_event() {
            Ok(e) => e,
            Err(e) => {
                let (line, column) = if offset >= text.len() {
                    text_end_position(text)
                } else {
                    text_position(text.as_bytes(), offset)
                };
                return Err(descriptor_error(
                    file,
                    Some(line),
                    Some(column),
                    &format!("malformed XML : {e}"),
                ));
            }
        };
        let is_empty = matches!(&event, Event::Empty(_));
        match event {
            Event::Start(e) | Event::Empty(e) => {
                let local = e.local_name();
                let element_name = local.as_ref().to_owned();
                if stack.is_empty() {
                    if root_name.is_some() || element_name != "ncs-package" {
                        return Err(descriptor_error(
                            file,
                            Some(1),
                            Some(1),
                            "expected root : ncs-package",
                        ));
                    }
                    root_name = Some(element_name.clone());
                }
                let mut path = stack.clone();
                path.push(element_name.clone());
                if path == ["ncs-package", "name"] {
                    in_name = true;
                    text_target = Some(path.clone());
                    current_text.clear();
                } else if path == ["ncs-package", "package-version"]
                    || path == ["ncs-package", "required-package", "name"]
                {
                    text_target = Some(path.clone());
                    current_text.clear();
                } else if path == ["ncs-package", "component"] {
                    components.push(PackageComponent::new("", ComponentKind::Other, None));
                } else if path == ["ncs-package", "component", "name"]
                    || path
                        == [
                            "ncs-package",
                            "component",
                            "application",
                            "python-class-name",
                        ]
                {
                    text_target = Some(path.clone());
                    current_text.clear();
                }
                if is_empty {
                    terminate_text(
                        &path,
                        &current_text,
                        &mut version,
                        &mut name,
                        &mut dependencies,
                        &mut components,
                    );
                } else {
                    stack.push(element_name);
                }
            }
            Event::Text(e) => {
                if text_target.is_some() {
                    match quick_xml::escape::unescape(e.as_ref()) {
                        Ok(value) => current_text.push_str(&value),
                        Err(err) => {
                            let (line, column) =
                                text_position(text.as_bytes(), offset.min(text.len()));
                            return Err(descriptor_error(
                                file,
                                Some(line),
                                Some(column),
                                &format!("invalid XML text : {err}"),
                            ));
                        }
                    }
                }
            }
            Event::CData(e) => {
                if text_target.is_some() {
                    current_text.push_str(e.as_ref());
                }
            }
            Event::End(e) => {
                let local = e.local_name().as_ref().to_owned();
                let path = stack.clone();
                if text_target.as_ref() == Some(&path) {
                    terminate_text(
                        &path,
                        &current_text,
                        &mut version,
                        &mut name,
                        &mut dependencies,
                        &mut components,
                    );
                    text_target = None;
                    current_text.clear();
                }
                if stack.pop().as_deref() != Some(local.as_str()) {
                    let (line, column) = text_position(text.as_bytes(), offset.min(text.len()));
                    return Err(descriptor_error(
                        file,
                        Some(line),
                        Some(column),
                        "inconsistent tags",
                    ));
                }
            }
            Event::DocType(_) => {
                return Err(descriptor_error(file, None, None, "DOCTYPE forbidden"));
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !stack.is_empty() {
        let (line, column) = text_end_position(text);
        return Err(descriptor_error(
            file,
            Some(line),
            Some(column),
            "tag not closed",
        ));
    }
    if root_name.is_none() {
        return Err(descriptor_error(
            file,
            Some(1),
            Some(1),
            "ncs-package root missing",
        ));
    }
    if !in_name {
        return Err(descriptor_error(file, None, None, "name element missing"));
    }
    components.retain(|c| !c.name.is_empty());
    Ok(MetaDescriptor {
        name,
        version,
        dependencies,
        components,
    })
}

fn terminate_text(
    path: &[String],
    content: &str,
    version: &mut Option<String>,
    name: &mut Option<String>,
    dependencies: &mut Vec<String>,
    components: &mut [PackageComponent],
) {
    let value = content.trim();
    match path
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["ncs-package", "name"] => *name = Some(value.to_owned()),
        ["ncs-package", "package-version"] => *version = Some(value.to_owned()),
        ["ncs-package", "required-package", "name"] if !dependencies.iter().any(|v| v == value) => {
            dependencies.push(value.to_owned())
        }
        ["ncs-package", "component", "name"] => {
            if let Some(c) = components.last_mut() {
                c.name = value.to_owned();
            }
        }
        [
            "ncs-package",
            "component",
            "application",
            "python-class-name",
        ] => {
            if let Some(c) = components.last_mut() {
                c.kind = ComponentKind::Python;
                c.python_class = Some(value.to_owned());
            }
        }
        _ => {}
    }
}

fn find_cycle(
    remaining_entries: &BTreeSet<String>,
    packages: &BTreeMap<String, Package>,
) -> Vec<String> {
    fn visit(
        name: &str,
        packages: &BTreeMap<String, Package>,
        states: &mut HashMap<String, u8>,
        path: &mut Vec<String>,
    ) -> Option<Vec<String>> {
        states.insert(name.to_owned(), 1);
        path.push(name.to_owned());
        if let Some(package) = packages.get(name) {
            for dep_item in &package.dependencies {
                if !packages.contains_key(dep_item) {
                    continue;
                }
                match states.get(dep_item).copied().unwrap_or(0) {
                    0 => {
                        if let Some(cycle) = visit(dep_item, packages, states, path) {
                            return Some(cycle);
                        }
                    }
                    1 => {
                        let index = path.iter().position(|n| n == dep_item).unwrap_or(0);
                        let mut cycle = path[index..].to_vec();
                        if let Some((i, _)) =
                            cycle.iter().enumerate().min_by_key(|(_, n)| n.as_bytes())
                        {
                            cycle.rotate_left(i);
                        }
                        return Some(cycle);
                    }
                    _ => {}
                }
            }
        }
        path.pop();
        states.insert(name.to_owned(), 2);
        None
    }
    let mut states = HashMap::new();
    let mut path = Vec::new();
    for name in remaining_entries {
        if states.get(name).copied().unwrap_or(0) == 0
            && let Some(cycle) = visit(name, packages, &mut states, &mut path)
        {
            return cycle;
        }
    }
    Vec::new()
}

// =================================================================================================
// J6 (WP601 contract, WP611 body): full loading, components, archives, reloading.
//
// Everything above in this file is the minimal J3 loader and **does not
// change**: the tests of `tests/chargeur_j3.rs` still compile. The types below are new; two
// names also exist in `meta_package`: `ComponentKind` (J3, here: two values; J6, in `meta_package`: the four
// types of a component). Neither replaces the other.
// =================================================================================================

/// Maximum size of a non-YANG package file read by the loader (template,
/// metadata): 8 MiB. YANG has its own configurable limit. Reads use `take(limit + 1)`: if one
/// byte more than the limit, it returns `LimitExceeded` (never an unbounded read,
/// even if the file grows between the check and the read).
pub const PACKAGE_FILE_SIZE_MAX: u64 = 8 * 1024 * 1024;
/// Default maximum size of a YANG source file (256 MiB).
pub const YANG_FILE_SIZE_MAX: u64 = 256 * 1024 * 1024;

/// Limits applied when opening an archive (`.tar`, `.tar.gz`, `.tgz`). An
/// archive is external data: no path, size or announced count is
/// used before being bounded (`BRIEF-TEST-7`). Beyond a limit: `InvalidArchive` or `LimitExceeded`.
///
/// ```
/// use nos_compat::loader::ArchiveLimits;
///
/// let l = ArchiveLimits::default();
/// assert_eq!(l.max_files, 10_000);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveLimits {
    /// Maximum total uncompressed size, in bytes (default 512 MiB).
    pub max_total_size: u64,
    /// Maximum size of one file, in bytes (default 128 MiB).
    pub max_file_size: u64,
    /// Maximum number of entries (default 10 000).
    pub max_files: u32,
    /// Maximum uncompressed-to-compressed size ratio
    /// (default 100): guard against the decompression bomb.
    pub max_report_compression: u32,
    /// Maximum depth of a path (default 32 components).
    pub max_depth: u32,
}

impl Default for ArchiveLimits {
    /// Values of the contract (see the type documentation). Function written.
    fn default() -> ArchiveLimits {
        ArchiveLimits {
            max_total_size: 512 * 1024 * 1024,
            max_file_size: 128 * 1024 * 1024,
            max_files: 10_000,
            max_report_compression: 100,
            max_depth: 32,
        }
    }
}

/// Settings of the [`Loader`] (`Default`: emulated NSO version 6.1.21).
///
/// ```
/// use nos_compat::loader::ConfigLoader;
///
/// let c = ConfigLoader::default();
/// assert_eq!(c.emulated_ncs_version, "6.1.21");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoader {
    /// Emulated NSO version (`BRIEF-PROD-8`), compared to `ncs-min-version` / `ncs-max-version` and
    /// exposed to Python (`__nos_compat__`). Default `6.1.21`, configurable.
    pub emulated_ncs_version: String,
    /// State directory: archives are extracted there (never
    /// next to the archive), under `<state>/packages/<name-d-archive>/`. Default `nos-state`.
    pub state_directory: PathBuf,
    /// Maximum size of one source YANG file, in MiB (default 256, maximum 256).
    pub yang_file_max_mib: u64,
    /// Limits for opening archives.
    pub archive_limits: ArchiveLimits,
    /// Folder of compatible `ncs` models (`NcsModelSource::from_folder`); `None`:
    /// `NcsModelSource::from_environment`.
    pub ncs_models: Option<PathBuf>,
}

impl Default for ConfigLoader {
    /// 6.1.21, `nos-state`, default limits, `ncs` models taken
    /// from the environment. Function written.
    fn default() -> ConfigLoader {
        ConfigLoader {
            emulated_ncs_version: "6.1.21".to_owned(),
            state_directory: PathBuf::from("nos-etat"),
            yang_file_max_mib: 256,
            archive_limits: ArchiveLimits::default(),
            ncs_models: None,
        }
    }
}

/// Status of a package (`oper-status` of NSO, `NSO-PKG-META-08`).
///
/// ```
/// assert_eq!(nos_compat::loader::PackageStatus::Active.text(), "active");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PackageStatus {
    /// Loaded: models, templates and supported components are in service.
    Active,
    /// In error: the error is in `PackageState::error`; the other packages are not touched.
    Error,
}

impl PackageStatus {
    /// Stable text of `packages list_entries`: `active`, `error`. Function written.
    pub fn text(self) -> &'static str {
        match self {
            PackageStatus::Active => "active",
            PackageStatus::Error => "error",
        }
    }
}

/// Status of a component in a package.
///
/// ```
/// assert_eq!(nos_compat::loader::ComponentStatus::NedWithoutProfile.text(), "ned-sans-profil");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ComponentStatus {
    /// Supported: Python class to start, NETCONF NED associated with a profile, `upgrade` recognized.
    Active,
    /// Error specific to the component.
    Error,
    /// Kind not supported (Java, `ned` CLI, generic, SNMP): `UnsupportedComponent`.
    NotSupported,
    /// `ned` NETCONF without associated profile: `NedWithoutProfile`.
    NedWithoutProfile,
}

impl ComponentStatus {
    /// Stable text of `packages list_entries`: `active`, `error`, `non-supported`, `ned-without-profile`.
    /// Function written.
    pub fn text(self) -> &'static str {
        match self {
            ComponentStatus::Active => "active",
            ComponentStatus::Error => "error",
            ComponentStatus::NotSupported => "non-supporte",
            ComponentStatus::NedWithoutProfile => "ned-sans-profil",
        }
    }
}

/// State of a component of a loaded package (`show packages`, `NSO-PKG-META-08`).
///
/// ```
/// use nos_compat::loader::{ComponentState, ComponentStatus};
///
/// # fn example(e: &ComponentState) {
/// if e.status == ComponentStatus::Active {
///     println!("{} {}", e.name, e.kind.label());
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentState {
    /// Name of the component.
    pub name: String,
    /// Type of the component and its data (kind, language, class).
    pub kind: crate::meta_package::ComponentKind,
    /// Python class for a Python application; `space-de-names:name` text of the `ned-id` for a
    /// NETCONF NED; `None` otherwise. This is the "class" column of `packages list_entries`.
    pub class_name: Option<String>,
    /// Status.
    pub status: ComponentStatus,
    /// Associated `nos-connect` profile (NETCONF NED), if `associate_ned_id` gave one.
    pub profile: Option<String>,
    /// Component error (`UnsupportedComponent`, `NedWithoutProfile`...), if the status is not `Active`.
    pub error: Option<CompatError>,
}

/// State of a package: everything `packages list_entries` displays. Equivalent
/// of `show packages` (name, version, `oper-status`, components: `NSO-PKG-META-08`, `NSO-DEVICE-NEDID-02`).
///
/// ```
/// use std::path::PathBuf;
/// use nos_compat::loader::{PackageState, PackageStatus};
///
/// let e = PackageState {
///     name: "l3vpn".to_owned(),
///     version: "1.0".to_owned(),
///     origin: PathBuf::from("/var/ncs/packages/l3vpn"),
///     status: PackageStatus::Active,
///     error: None,
///     warnings: Vec::new(),
///     components: Vec::new(),
///     vm: None,
/// };
/// assert!(e.error.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageState {
    /// Package name (that of the metadata; if reading failed: the folder name).
    pub name: String,
    /// `package-version`, as text; empty if the metadata is unreadable.
    pub version: String,
    /// Folder or archive the package comes from, as given at loading.
    pub origin: PathBuf,
    /// Status.
    pub status: PackageStatus,
    /// Package error (never several: the first one met in the order of the contract).
    pub error: Option<CompatError>,
    /// Warnings (`multiprocessing` reduced to `threading`, inconsistent archive name, forced
    /// removal...), one text per warning, in the order they were produced.
    pub warnings: Vec<String>,
    /// Components, in file order.
    pub components: Vec<ComponentState>,
    /// Name of the Python VM that serves this package, if it has one.
    pub vm: Option<String>,
}

/// A loaded package: its state, its metadata and its J3 content (folder, models, templates).
/// A package in error has neither `meta` nor `package` if reading failed earlier.
///
/// ```
/// # fn example(p: &nos_compat::loader::LoadedPackage) {
/// println!("{}", p.state.name);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedPackage {
    /// Displayable state.
    pub state: PackageState,
    /// Metadata read by `meta_package::read_package_directory`.
    pub meta: Option<crate::meta_package::MetaPackage>,
    /// Package content: folder (extracted if archive), `src/yang/`, `templates/`.
    pub package: Option<Package>,
}

/// The set of loaded packages: **an immutable snapshot**, published at once
/// by `do_load` and `reload`; a transaction that took it holds it until its end (`reload_modified_template`).
///
/// ```no_run
/// # fn example(e: &nos_compat::loader::PackageSet) {
/// for p in &e.packages {
///     println!("{} {}", p.state.name, p.state.status.text());
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct PackageSet {
    /// The packages **in loading order**: a package comes after those it
    /// requires; on a tie the smallest name first (J3 rule, `sort`); stable from one
    /// launch to another. Packages in error are at the end, sorted by name.
    pub packages: Vec<LoadedPackage>,
    /// Compiled YANG context: compatible `ncs` models, then `src/yang/` of each active package.
    /// `None`: no active package.
    pub yang_context: Option<std::sync::Arc<nos_yang::context::YangContext>>,
    /// Device schemas compiled independently for each NETCONF NED identity.
    pub ned_schemas:
        BTreeMap<crate::meta_package::NedIdentity, std::sync::Arc<nos_yang::context::YangContext>>,
    /// NSO version emulated with which the set was validated.
    pub emulated_ncs_version: String,
}

impl std::fmt::Debug for PackageSet {
    /// Names and statuses of the packages only.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<(&str, PackageStatus)> = self
            .packages
            .iter()
            .map(|p| (p.state.name.as_str(), p.state.status))
            .collect();
        f.debug_struct("EnsemblePaquets")
            .field("paquets", &names)
            .field("version_ncs_emulee", &self.emulated_ncs_version)
            .finish()
    }
}

/// What the server knows of the service instances, which the loader
/// ignores (M7): per package, the identifiers of the instances. Used to
/// refuse the removal of a package that has instances (`NSO-PKG-CHARGEMENT-06`).
///
/// ```
/// use nos_compat::loader::ReloadOptions;
///
/// let o = ReloadOptions::default();
/// assert!(!o.force && o.instances_by_package.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReloadOptions {
    /// `--force` overrides the refusal to remove a package that has
    /// instances (a warning is written). Never override `ModifiedSchema`.
    pub force: bool,
    /// Service instances per package name (text identifiers),
    /// filled in by the server from the service memory.
    pub instances_by_package: BTreeMap<String, Vec<String>>,
}

/// Result of a package in a reload: `<name> : true|false` of `packages reload`
/// (`NSO-PKG-CHARGEMENT-04`).
///
/// ```
/// use nos_compat::loader::PackageResult;
///
/// let r = PackageResult { name: "p".to_owned(), ok: true, error: None };
/// assert!(r.ok);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageResult {
    /// Package name.
    pub name: String,
    /// True: the package is loaded (new, unchanged or modified). False: in error.
    pub ok: bool,
    /// Error, when `ok` is false.
    pub error: Option<CompatError>,
}

/// Report of a **published** reload (a refused reload returns
/// an error, not a report). The name lists are sorted.
///
/// A package that became invalid while others change is not a refusal: the reload
/// is **all or nothing**, so the old set stays in service, nothing is published,
/// and the report is returned with `published = false`, `ok = false` for that package and the error (`NSO-PKG-CHARGEMENT-03`).
///
/// ```
/// use nos_compat::loader::ReloadReport;
///
/// assert!(!ReloadReport::default().published);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReloadReport {
    /// `true`: the new set replaced the old one. `false`: the old one remains (invalid package).
    pub published: bool,
    /// One result per known package (old or new), sorted by name.
    pub results: Vec<PackageResult>,
    /// Added packages.
    pub added_items: Vec<String>,
    /// Removed packages.
    pub removed_entries: Vec<String>,
    /// Packages whose content changed (byte
    /// comparison or `DefaultHasher`, without a new dependency).
    pub modifies: Vec<String>,
    /// Identical packages: **not restarted**.
    pub unchanged_list: Vec<String>,
    /// Packages in error with their error.
    pub in_error: Vec<(String, CompatError)>,
    /// Warnings (forced removal of a package that had instances, ...).
    pub warnings: Vec<String>,
    /// VM to start (new VM).
    pub vm_to_launch: Vec<String>,
    /// VM to stop (no package left).
    pub vm_to_stop: Vec<String>,
    /// VM to restart: those of packages added to an existing VM, modified (Python
    /// code changed) or removed from a VM that continues, and only those (`NSO-PYAPI-VM-03`).
    pub vm_to_relaunch: Vec<String>,
}

type PackageContent = Vec<(String, u64)>;
type PackageFingerprints = BTreeMap<String, PackageContent>;
type SchemaFingerprints = BTreeMap<(String, String), u64>;

/// The complete J6 loader: loads one or more package directories or archives, resolves
/// dependencies and versions, describes Python VMs and reloads **all or nothing**.
///
/// Starts no process (the VMs are described, not started:
/// WP612), **never** writes into package directories (only into
/// the state directory), never opens a compiled file (`load-dir/*.fxs`, `*.ccl`,
/// `ncsc-out/`, `private-jar/`, `shared-jar/`: `BRIEF-JUR-1`) and runs no Java component.
///
/// `Loader` is `Send + Sync`: the server shares it; `do_load` and `reload` are
/// mutually exclusive; `state`, `definitions_vm` and `set` do not block.
///
/// ```no_run
/// use std::path::PathBuf;
/// use nos_compat::loader::{Loader, ConfigLoader, ReloadOptions};
///
/// # async fn example() -> Result<(), nos_compat::errors::CompatError> {
/// let loader = Loader::new(ConfigLoader::default());
/// let set = loader.do_load(&[PathBuf::from("/var/ncs/packages")]).await?;
/// println!("{} packages", set.packages.len());
/// let report = loader.reload(&ReloadOptions::default()).await?;
/// println!("{} item(s) added", report.added_items.len());
/// # Ok(()) }
/// ```
pub struct Loader {
    config: ConfigLoader,
    op_lock: tokio::sync::Mutex<()>,
    ned_to_profile: std::sync::RwLock<BTreeMap<crate::meta_package::NedIdentity, String>>,
    paths: std::sync::RwLock<Vec<PathBuf>>,
    current: std::sync::RwLock<Option<std::sync::Arc<PackageSet>>>,
    fingerprints_content: std::sync::RwLock<PackageFingerprints>,
    schemas_content: std::sync::RwLock<SchemaFingerprints>,
}

impl Loader {
    /// Empty loader: no path, no NED association. Function written.
    ///
    /// ```no_run
    /// use nos_compat::loader::{Loader, ConfigLoader};
    ///
    /// let c = Loader::new(ConfigLoader::default());
    /// assert!(c.state().is_empty());
    /// ```
    pub fn new(config: ConfigLoader) -> Loader {
        Loader {
            config,
            op_lock: tokio::sync::Mutex::new(()),
            ned_to_profile: std::sync::RwLock::new(BTreeMap::new()),
            paths: std::sync::RwLock::new(Vec::new()),
            current: std::sync::RwLock::new(None),
            fingerprints_content: std::sync::RwLock::new(BTreeMap::new()),
            schemas_content: std::sync::RwLock::new(BTreeMap::new()),
        }
    }

    /// The settings. Function written.
    ///
    /// ```
    /// # use nos_compat::loader::{Loader, ConfigLoader};
    /// let c = Loader::new(ConfigLoader::default());
    /// assert_eq!(c.config().emulated_ncs_version, "6.1.21");
    /// ```
    pub fn config(&self) -> &ConfigLoader {
        &self.config
    }

    fn save_content(&self, set: &PackageSet) -> Result<(), CompatError> {
        let mut fingerprints = BTreeMap::new();
        let mut schemas = BTreeMap::new();
        for p in &set.packages {
            let content = fingerprint_package(p)?;
            let index_content: BTreeMap<_, _> = content
                .iter()
                .map(|(path, fingerprint)| (path.as_str(), *fingerprint))
                .collect();
            if let Some(q) = &p.package {
                for f in q.yang_models() {
                    if let Some(name) = f.file_stem() {
                        let path = relative_package_key(q.folder(), f);
                        if let Some(fingerprint) = index_content.get(path.as_str()) {
                            schemas.insert(
                                (p.state.name.clone(), name.to_string_lossy().into_owned()),
                                *fingerprint,
                            );
                        }
                    }
                }
            }
            fingerprints.insert(p.state.name.clone(), content);
        }
        *self
            .fingerprints_content
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fingerprints;
        *self
            .schemas_content
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = schemas;
        Ok(())
    }

    /// Maps an NSO `ned-id` to a profile `nos-connect` (option B of the contract: a table
    /// in the server configuration, applied by WP618 **before** `do_load`;
    /// reversible, `NSO-PKG-NEDID-01`, `BRIEF-PROD-3`). Without a mapping, a NETCONF `ned` component is
    /// `NedWithoutProfile`. A second mapping of the same `ned-id` replaces the first.
    ///
    /// ```no_run
    /// use nos_compat::loader::{Loader, ConfigLoader};
    /// use nos_compat::meta_package::NedIdentity;
    ///
    /// let c = Loader::new(ConfigLoader::default());
    /// c.associate_ned_id(NedIdentity::new("urn:exemple:ned", "ned-reseau"), "netconf-standard");
    /// ```
    pub fn associate_ned_id(&self, ned_id: crate::meta_package::NedIdentity, profile: &str) {
        self.ned_to_profile
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ned_id, profile.to_owned());
    }

    /// Loads the given paths (each path is a **package directory** whose
    /// subfolders are packages, or a **package** itself, or an **archive** `.tar`,
    /// `.tar.gz`, `.tgz`) and publishes the whole set at once. Keeps the paths for `reload`.
    ///
    /// **Package files** (YANG, templates, metadata, `python/`): only **regular**
    /// files are read (`symlink_metadata`, then a type check on the opened file); a link,
    /// a named pipe or a device is refused (`NonOrdinaryFile`); each read is bounded by
    /// `take(PACKAGE_FILE_SIZE_MAX + 1)`. In a **folder** package, a symbolic link to `src/yang`, `templates` or `python/`
    /// is resolved: if it leaves the package folder, `LinkOutOfPackage`; if it stays
    /// inside, it is followed, at most `max_files` entries and without visiting
    /// the same target twice (a link loop is a `LimitExceeded`).
    ///
    /// **Archives**: refusal of absolute paths, of `..`, of **all** links (symbolic **and**
    /// hard), of special files, of `setuid`, `setgid` and `sticky` permissions, and of **duplicate
    /// entries** (same path twice). Extraction into a **temporary** folder of the state
    /// directory (`<state>/packages/.<name>.tmp-<n>`, created fresh), files created with `create_new` (no link followed),
    /// permissions normalized (`0644`, `0755` for folders); once the archive is fully accepted,
    /// the temporary folder is **renamed** to `<state>/packages/<name>` (the old one is moved first, then
    /// deleted); on error, the temporary folder is deleted and nothing is published.
    ///
    /// Steps: list each entry → extract archives under the state directory
    /// (absolute paths, `..`, links, special files refused; limits of `ArchiveLimits`) →
    /// read the metadata (`meta_package`) → detect duplicates (`DuplicatedPackage`, neither of the two
    /// loaded) → sort according to `required-package` → for each package: versions and
    /// dependencies, `src/yang/` compiled in a new M1 context, templates (J3),
    /// classification of components → group into VMs → publish.
    ///
    /// An error **of one package** (metadata, version, dependency, component,
    /// YANG) does not stop the others: the package is in `PackageStatus::Error` in the set. Only
    /// the errors that concern the path itself are returned here.
    ///
    /// # Errors
    ///
    /// `MissingPackage` (path absent), `Io`, `InvalidArchive`, `LimitExceeded` (hostile archive: only that
    /// archive is discarded if the other paths are valid, otherwise the
    /// error is returned), `Yang` (unreadable `ncs` context).
    ///
    /// ```no_run
    /// # use std::path::PathBuf;
    /// # async fn example(c: &nos_compat::loader::Loader) -> Result<(), nos_compat::errors::CompatError> {
    /// let _ensemble = c.do_load(&[PathBuf::from("/var/ncs/packages")]).await?;
    /// # Ok(()) }
    /// ```
    pub async fn do_load(
        &self,
        paths: &[PathBuf],
    ) -> Result<std::sync::Arc<PackageSet>, CompatError> {
        let _guard = self.op_lock.lock().await;
        let prepare = self.prepare(paths, false, &mut Vec::new())?;
        self.save_content(&prepare)?;
        *self
            .paths
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = paths.to_vec();
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(prepare.clone());
        cleanup_stale_snapshots(&self.config.state_directory, std::slice::from_ref(&prepare));
        Ok(prepare)
    }

    /// Reloads the retained paths (`packages reload`): **all or nothing**. Prepares a new
    /// set beside the old one, compares it (additions, removals, changes by
    /// content), refuses what must be refused, then swaps it in at once. The
    /// old set remains usable throughout the operation and after a failure.
    ///
    /// Refusal (`ReloadRefused`): a YANG module **already loaded** whose text
    /// changes (`ModifiedSchema`: schema update is the work of J8); removal of
    /// a package whose `instances_by_package` lists instances, unless `force` (`RemovalWithInstances`,
    /// warning with `force`). Adding a package and changing templates
    /// or Python code are accepted. A package that became invalid
    /// gives `published = false` (see [`ReloadReport`]). In `RemovalWithInstances`, the instance list is bounded
    /// (first 10, 128 bytes each, `total` given).
    ///
    /// **Publication to the registry**: after a successful `reload`, WP618 replaces
    /// the external callback of each affected point by `ServicePointRegistry::replace_external_callback` (**atomic** swap,
    /// without a gap); it never does "unregister, then register".
    ///
    /// # Errors
    ///
    /// `ReloadRefused`, `MissingPackage` (the directory has disappeared: old set intact),
    /// `Io`, and those of `do_load`. `MissingPackage` too if `do_load` was never called.
    ///
    /// ```no_run
    /// # use nos_compat::loader::{Loader, ReloadOptions};
    /// # async fn example(c: &Loader) -> Result<(), nos_compat::errors::CompatError> {
    /// let report = c.reload(&ReloadOptions::default()).await?;
    /// for r in &report.results {
    ///     println!("{} : {}", r.name, r.ok);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn reload(&self, options: &ReloadOptions) -> Result<ReloadReport, CompatError> {
        let _guard = self.op_lock.lock().await;
        let paths = self
            .paths
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if paths.is_empty() {
            return Err(CompatError::MissingPackage {
                folder: PathBuf::new(),
            });
        }
        let old = self.set().ok_or_else(|| CompatError::MissingPackage {
            folder: PathBuf::new(),
        })?;
        let mut snapshots = SnapshotsCleaner {
            paths: Vec::new(),
            preserve: false,
        };
        let new = self.prepare(&paths, true, &mut snapshots.paths)?;
        let previous_fingerprints = self
            .fingerprints_content
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let previous_schemas = self
            .schemas_content
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut report = compare_sets(&old, &new, &previous_fingerprints)?;
        if let Some((package, module)) = schema_modified(&new, &previous_schemas)? {
            return Err(CompatError::ReloadRefused {
                reason: crate::errors::ReloadReason::ModifiedSchema { package, module },
            });
        }
        for name in &report.removed_entries {
            if let Some(instances) = options
                .instances_by_package
                .get(name)
                .filter(|v| !v.is_empty())
            {
                if !options.force {
                    let mut instances = instances.clone();
                    instances.sort();
                    let total = instances.len();
                    instances.truncate(10);
                    for i in &mut instances {
                        *i = truncate_text(i, 128);
                    }
                    return Err(CompatError::ReloadRefused {
                        reason: crate::errors::ReloadReason::RemovalWithInstances {
                            package: name.clone(),
                            total,
                            instances,
                        },
                    });
                }
                report.warnings.push(format!(
                    "forced removal of {name} with {} instance(s)",
                    instances.len()
                ));
            }
        }
        if new
            .packages
            .iter()
            .any(|p| p.state.status == PackageStatus::Error)
        {
            report.published = false;
            let mut by_name = BTreeMap::new();
            for p in &old.packages {
                by_name.insert(
                    p.state.name.clone(),
                    PackageResult {
                        name: p.state.name.clone(),
                        ok: true,
                        error: None,
                    },
                );
            }
            for p in &new.packages {
                by_name.insert(
                    p.state.name.clone(),
                    PackageResult {
                        name: p.state.name.clone(),
                        ok: p.state.status == PackageStatus::Active,
                        error: p.state.error.clone(),
                    },
                );
            }
            report.results = by_name.into_values().collect();
            report.in_error = new
                .packages
                .iter()
                .filter(|p| p.state.status == PackageStatus::Error)
                .map(|p| {
                    (
                        p.state.name.clone(),
                        p.state
                            .error
                            .clone()
                            .unwrap_or_else(|| CompatError::InvalidArchive {
                                file: p.state.origin.clone(),
                                reason: "invalid package".to_owned(),
                            }),
                    )
                })
                .collect();
            report.in_error.sort_by(|a, b| a.0.cmp(&b.0));
            report.results.sort_by(|a, b| a.name.cmp(&b.name));
            report.results.dedup_by(|a, b| a.name == b.name);
            return Ok(report);
        }
        report.published = true;
        report.results = new
            .packages
            .iter()
            .map(|p| PackageResult {
                name: p.state.name.clone(),
                ok: p.state.status == PackageStatus::Active,
                error: p.state.error.clone(),
            })
            .collect();
        self.save_content(&new)?;
        compute_vms(&old, &new, &mut report);
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(std::sync::Arc::clone(&new));
        snapshots.preserve = true;
        if std::sync::Arc::strong_count(&old) == 1 {
            drop(old);
            cleanup_stale_snapshots(&self.config.state_directory, std::slice::from_ref(&new));
        } else {
            cleanup_stale_snapshots(&self.config.state_directory, &[old, new]);
        }
        Ok(report)
    }

    /// The current set, if there is one (snapshot: a `Arc`). Fast function.
    ///
    /// ```
    /// # use nos_compat::loader::{Loader, ConfigLoader};
    /// let c = Loader::new(ConfigLoader::default());
    /// assert!(c.set().is_none());
    /// ```
    pub fn set(&self) -> Option<std::sync::Arc<PackageSet>> {
        self.current
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the compiled device schema for a loaded NETCONF NED identity.
    pub fn ned_schema(
        &self,
        identity: &crate::meta_package::NedIdentity,
    ) -> Option<std::sync::Arc<nos_yang::context::YangContext>> {
        self.set()?.ned_schemas.get(identity).cloned()
    }

    /// The state of each package, sorted by name (`packages list_entries`). Empty before the first `do_load`.
    ///
    /// ```no_run
    /// # fn example(c: &nos_compat::loader::Loader) {
    /// for p in c.state() {
    ///     println!("{} {}", p.name, p.status.text());
    /// }
    /// # }
    /// ```
    pub fn state(&self) -> Vec<PackageState> {
        let mut e: Vec<PackageState> = self
            .set()
            .map(|x| x.packages.iter().map(|p| p.state.clone()).collect())
            .unwrap_or_default();
        e.sort_by(|a: &PackageState, b| a.name.cmp(&b.name));
        e
    }

    /// The Python VMs to start for the current set, sorted by name: one per
    /// `vm-name` (or per package without `vm-name`) for the **active** packages that
    /// have a `python/` folder and a Python `application` component (`NSO-PYAPI-VM-01`, `-03`). `PYTHONPATH` = `python/`
    /// folder of each package of the VM, then those of the required packages
    /// that have one (`NSO-PYAPI-VM-02`); `multiprocessing` is brought back to `Threading` with a warning in
    /// `PackageState::warnings`. A package without `python/` (template only) has no VM. The loader
    /// does not depend on the bridge: it only describes.
    ///
    /// ```no_run
    /// # fn example(c: &nos_compat::loader::Loader) {
    /// for vm in c.definitions_vm() {
    ///     println!("{} : {:?}", vm.name, vm.packages);
    /// }
    /// # }
    /// ```
    pub fn definitions_vm(&self) -> Vec<crate::python_bridge::DefinitionVm> {
        build_vm_definitions(self.set().as_deref())
    }
}

fn io_compat(path: &Path, e: std::io::Error) -> CompatError {
    CompatError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

fn read_package_file(path: &Path) -> Result<Vec<u8>, CompatError> {
    let limit = if path
        .components()
        .any(|component| component.as_os_str() == "yang")
        && path
            .components()
            .any(|component| component.as_os_str() == "src")
    {
        YANG_FILE_SIZE_MAX
    } else {
        PACKAGE_FILE_SIZE_MAX
    };
    let metadata = fs::metadata(path).map_err(|e| io_compat(path, e))?;
    if !metadata.is_file() {
        return Err(CompatError::NonOrdinaryFile {
            file: path.to_path_buf(),
        });
    }
    if metadata.len() > limit {
        return Err(CompatError::LimitExceeded {
            file: path.to_path_buf(),
            limit: "taille-fichier".to_owned(),
            maximum: limit,
        });
    }
    let file = fs::File::open(path).map_err(|e| io_compat(path, e))?;
    let mut bytes = Vec::new();
    std::io::Read::take(file, limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_compat(path, e))?;
    if bytes.len() as u64 > limit {
        return Err(CompatError::LimitExceeded {
            file: path.to_path_buf(),
            limit: "taille-fichier".to_owned(),
            maximum: limit,
        });
    }
    Ok(bytes)
}

fn fingerprint_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn fingerprint_file(path: &Path) -> Result<u64, CompatError> {
    Ok(fingerprint_bytes(&read_package_file(path)?))
}

fn load_error(path: &Path, error: CompatError) -> LoadedPackage {
    let name = path
        .file_name()
        .and_then(|x| x.to_str())
        .unwrap_or("unknown")
        .to_owned();
    LoadedPackage {
        state: PackageState {
            name,
            version: String::new(),
            origin: path.to_path_buf(),
            status: PackageStatus::Error,
            error: Some(error),
            warnings: Vec::new(),
            components: Vec::new(),
            vm: None,
        },
        meta: None,
        package: None,
    }
}

fn verify_package_bounds(dir: &Path, yang_limit: u64) -> Result<(), CompatError> {
    for rel in [
        "package-meta-data.xml",
        "src",
        "src/yang",
        "templates",
        "python",
    ] {
        let p = dir.join(rel);
        let md = match fs::symlink_metadata(&p) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_compat(&p, e)),
        };
        if md.file_type().is_symlink() {
            let target = fs::canonicalize(&p).map_err(|e| io_compat(&p, e))?;
            let root = fs::canonicalize(dir).map_err(|e| io_compat(dir, e))?;
            if !target.starts_with(root) {
                return Err(CompatError::LinkOutOfPackage { path: p });
            }
        }
    }
    let mut count = 0usize;
    browse_files(&dir.join("src/yang"), &mut count, &mut |p| {
        let m = fs::symlink_metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.file_type().is_file() && !m.file_type().is_symlink() {
            return Err(CompatError::NonOrdinaryFile {
                file: p.to_path_buf(),
            });
        }
        if m.len() > yang_limit {
            return Err(CompatError::LimitExceeded {
                file: p.to_path_buf(),
                limit: "taille-fichier".to_owned(),
                maximum: yang_limit,
            });
        }
        Ok(())
    })?;
    browse_files(&dir.join("templates"), &mut count, &mut |p| {
        let m = fs::metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.file_type().is_file() && !m.file_type().is_symlink() {
            return Err(CompatError::NonOrdinaryFile {
                file: p.to_path_buf(),
            });
        }
        if m.len() > PACKAGE_FILE_SIZE_MAX {
            return Err(CompatError::LimitExceeded {
                file: p.to_path_buf(),
                limit: "taille-fichier".to_owned(),
                maximum: PACKAGE_FILE_SIZE_MAX,
            });
        }
        Ok(())
    })?;
    browse_files(&dir.join("python"), &mut count, &mut |p| {
        let m = fs::metadata(p).map_err(|e| io_compat(p, e))?;
        if !m.is_file() {
            return Err(CompatError::NonOrdinaryFile {
                file: p.to_path_buf(),
            });
        }
        if m.len() > PACKAGE_FILE_SIZE_MAX {
            return Err(CompatError::LimitExceeded {
                file: p.to_path_buf(),
                limit: "taille-fichier".to_owned(),
                maximum: PACKAGE_FILE_SIZE_MAX,
            });
        }
        Ok(())
    })?;
    Ok(())
}

fn browse_files<F>(dir: &Path, count: &mut usize, f: &mut F) -> Result<(), CompatError>
where
    F: FnMut(&Path) -> Result<(), CompatError>,
{
    let Ok(root) = fs::canonicalize(dir) else {
        return if !dir.exists() {
            Ok(())
        } else {
            Err(io_compat(dir, std::io::Error::other("root inaccessible")))
        };
    };
    let mut seen_items = HashSet::new();
    let mut active_items = HashSet::new();
    let mut stack = vec![(dir.to_path_buf(), false)];
    while let Some((path, output)) = stack.pop() {
        let canonical = fs::canonicalize(&path).map_err(|e| io_compat(&path, e))?;
        if !canonical.starts_with(&root) {
            return Err(CompatError::LinkOutOfPackage { path });
        }
        if output {
            active_items.remove(&canonical);
            continue;
        }
        if active_items.contains(&canonical) {
            return Err(CompatError::LimitExceeded {
                file: path,
                limit: "boucle-liens".to_owned(),
                maximum: 10_000,
            });
        }
        if !seen_items.insert(canonical.clone()) {
            continue;
        }
        active_items.insert(canonical.clone());
        let rd = fs::read_dir(&canonical).map_err(|e| io_compat(&canonical, e))?;
        let mut entries = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| io_compat(&canonical, e))?;
            *count = count.saturating_add(1);
            if *count > 10_000 {
                return Err(CompatError::LimitExceeded {
                    file: entry.path(),
                    limit: "fichiers-paquet".to_owned(),
                    maximum: 10_000,
                });
            }
            entries.push(entry.path());
        }
        entries.sort();
        stack.push((canonical.clone(), true));
        for entry in entries.into_iter().rev() {
            let metadata = fs::symlink_metadata(&entry).map_err(|e| io_compat(&entry, e))?;
            if metadata.file_type().is_symlink() {
                let target = fs::canonicalize(&entry).map_err(|e| io_compat(&entry, e))?;
                if !target.starts_with(&root) {
                    return Err(CompatError::LinkOutOfPackage { path: entry });
                }
                if fs::metadata(&target)
                    .map_err(|e| io_compat(&entry, e))?
                    .is_dir()
                {
                    if active_items.contains(&target) {
                        return Err(CompatError::LimitExceeded {
                            file: entry,
                            limit: "boucle-liens".to_owned(),
                            maximum: 10_000,
                        });
                    }
                    stack.push((target, false));
                } else {
                    f(&entry)?;
                }
            } else if metadata.is_dir() {
                stack.push((entry, false));
            } else {
                f(&entry)?;
            }
        }
    }
    Ok(())
}

fn classify_component(
    name: &str,
    c: &crate::meta_package::Component,
    table: &std::sync::RwLock<BTreeMap<crate::meta_package::NedIdentity, String>>,
) -> (
    crate::meta_package::ComponentKind,
    Option<String>,
    ComponentStatus,
    Option<String>,
    Option<CompatError>,
) {
    use crate::meta_package::{ApplicationLanguage, ComponentKind as G, NedKind};
    match &c.kind {
        G::Application(a) if a.language == ApplicationLanguage::Python => (
            c.kind.clone(),
            Some(a.class_name.clone()),
            ComponentStatus::Active,
            None,
            None,
        ),
        G::Upgrade(_) => (c.kind.clone(), None, ComponentStatus::Active, None, None),
        G::Ned(n) if n.kind == NedKind::Netconf => {
            let id = n.ned_id.clone();
            if let Some(id) = id {
                let profile = table
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&id)
                    .cloned();
                match profile {
                    Some(p) => (
                        c.kind.clone(),
                        Some(id.to_string()),
                        ComponentStatus::Active,
                        Some(p),
                        None,
                    ),
                    None => {
                        let e = CompatError::NedWithoutProfile {
                            package: name.to_owned(),
                            ned_id: id.to_string(),
                        };
                        (
                            c.kind.clone(),
                            Some(id.to_string()),
                            ComponentStatus::NedWithoutProfile,
                            None,
                            Some(e),
                        )
                    }
                }
            } else {
                let e = CompatError::NedWithoutProfile {
                    package: name.to_owned(),
                    ned_id: String::new(),
                };
                (
                    c.kind.clone(),
                    None,
                    ComponentStatus::NedWithoutProfile,
                    None,
                    Some(e),
                )
            }
        }
        _ => {
            let kind = c.kind.label().to_owned();
            let e = CompatError::UnsupportedComponent {
                package: name.to_owned(),
                component: c.name.clone(),
                kind,
            };
            (
                c.kind.clone(),
                None,
                ComponentStatus::NotSupported,
                None,
                Some(e),
            )
        }
    }
}

fn validate_package_yang(
    ncs: &Option<PathBuf>,
    search_dirs: &[PathBuf],
    package: &(String, crate::meta_package::MetaPackage, Package),
) -> Result<(), CompatError> {
    let mut builder = yang_context_builder(ncs)?;
    for directory in search_dirs {
        builder = builder.search_path(directory);
    }
    for file in package.2.yang_models() {
        builder = builder.add_file(file)?;
    }
    builder.compile()?;
    Ok(())
}

fn package_yang_search_dirs(
    all_items: &[(String, crate::meta_package::MetaPackage, Package)],
    valid: &[bool],
    package_indices: &std::collections::HashMap<&str, usize>,
    package_index: usize,
) -> Vec<PathBuf> {
    let mut pending = vec![package_index];
    let mut visited = std::collections::HashSet::new();
    let mut directories = Vec::new();
    let mut seen_directories = std::collections::HashSet::new();
    while let Some(index) = pending.pop() {
        if !visited.insert(index) || !valid.get(index).copied().unwrap_or(false) {
            continue;
        }
        let Some((_, metadata, package)) = all_items.get(index) else {
            continue;
        };
        for file in package.yang_models() {
            if let Some(directory) = file.parent()
                && seen_directories.insert(directory.to_path_buf())
            {
                directories.push(directory.to_path_buf());
            }
        }
        for dependency in &metadata.required_packages {
            if let Some(&dependency_index) = package_indices.get(dependency.name.as_str()) {
                pending.push(dependency_index);
            }
        }
    }
    directories
}

type CompiledContextOutcome = (
    Option<std::sync::Arc<nos_yang::context::YangContext>>,
    Vec<(String, CompatError)>,
);

fn compile_context(
    ncs: &Option<PathBuf>,
    active_items: &[(String, crate::meta_package::MetaPackage, Package)],
) -> Result<CompiledContextOutcome, CompatError> {
    if active_items.is_empty() {
        return Ok((None, Vec::new()));
    }
    let build_for = |subset: &[(String, crate::meta_package::MetaPackage, Package)]|
     -> Result<nos_yang::context::YangContext, CompatError> {
        let mut c = yang_context_builder(ncs)?;
        let mut seen_dirs = std::collections::HashSet::new();
        for (_, _, p) in subset {
            for y in p.yang_models() {
                if let Some(dir) = y.parent()
                    && seen_dirs.insert(dir.to_path_buf())
                {
                    c = c.search_path(dir);
                }
            }
        }
        for (_, _, p) in subset {
            for y in p.yang_models() {
                c = c.add_file(y)?;
            }
        }
        Ok(c.compile()?)
    };
    if let Ok(compiled) = build_for(active_items) {
        return Ok((Some(std::sync::Arc::new(compiled)), Vec::new()));
    }
    // Validate base NCS context alone so a genuinely broken NCS model override still surfaces.
    let _ = yang_context_builder(ncs)?.compile()?;
    let mut kept = Vec::with_capacity(active_items.len());
    let mut demoted = Vec::new();
    let mut failed_names = std::collections::HashSet::new();
    let mut last_ctx = None;
    for item in active_items {
        if let Some(dep) = item
            .1
            .required_packages
            .iter()
            .find(|d| failed_names.contains(&d.name))
        {
            failed_names.insert(item.0.clone());
            demoted.push((
                item.0.clone(),
                CompatError::MissingDependency {
                    package: item.0.clone(),
                    required: dep.name.clone(),
                },
            ));
            continue;
        }
        let mut candidate = kept.clone();
        candidate.push(item.clone());
        match build_for(&candidate) {
            Ok(ctx) => {
                kept = candidate;
                last_ctx = Some(std::sync::Arc::new(ctx));
            }
            Err(err) => {
                failed_names.insert(item.0.clone());
                demoted.push((item.0.clone(), err));
            }
        }
    }
    Ok((last_ctx, demoted))
}

fn compile_ned_schema(
    ncs: &Option<PathBuf>,
    identity: &crate::meta_package::NedIdentity,
    package: &Package,
) -> Result<std::sync::Arc<nos_yang::context::YangContext>, CompatError> {
    let existing = ned_schema_builder(ncs, package)?.compile()?;
    if let Some(module) = existing
        .modules_ref()
        .iter()
        .find(|module| module.namespace == identity.namespace)
        && existing.identity(&module.name, &identity.name).is_some()
    {
        return Ok(std::sync::Arc::new(existing));
    }
    let mut builder = ned_schema_builder(ncs, package)?;
    let namespace = identity
        .namespace
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let name = &identity.name;
    let identity_module = format!(
        "module nos-ned-identity {{ yang-version 1.1; namespace \"{namespace}\"; prefix nedid; import tailf-ncs-ned {{ prefix ned; }} identity {name} {{ base ned:netconf-ned-id; }} }}"
    );
    builder = builder.add_module_text(&identity_module, nos_yang::context::FormatSource::Yang)?;
    Ok(std::sync::Arc::new(builder.compile()?))
}

fn ned_schema_builder(
    ncs: &Option<PathBuf>,
    package: &Package,
) -> Result<nos_yang::context::ContextBuilder, CompatError> {
    let mut builder = nos_yang::context::ContextBuilder::new();
    let source = if let Some(folder) = ncs {
        Some(crate::ncs_models::NcsModelSource::from_folder(folder)?)
    } else {
        crate::ncs_models::NcsModelSource::from_environment()?
    };
    if let Some(source) = source {
        builder = source.add_to_builder(builder)?;
    }
    for model in package.yang_models() {
        builder = builder.add_file(model)?;
    }
    Ok(builder)
}

fn yang_context_builder(
    ncs: &Option<PathBuf>,
) -> Result<nos_yang::context::ContextBuilder, CompatError> {
    let mut c = nos_yang::context::ContextBuilder::new();
    if let Some(d) = ncs {
        c = crate::ncs_models::NcsModelSource::from_folder(d)?.add_to_builder(c)?;
    } else if let Some(s) = crate::ncs_models::NcsModelSource::from_environment()? {
        c = s.add_to_builder(c)?;
    }
    Ok(c)
}

fn validate_archive_path(path: &Path, depth: u32) -> Option<PathBuf> {
    if path.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    let mut n = 0u32;
    for c in path.components() {
        match c {
            std::path::Component::Normal(x) => {
                n = n.saturating_add(1);
                if n > depth {
                    return None;
                }
                out.push(x)
            }
            _ => return None,
        }
    }
    if out.as_os_str().is_empty() {
        None
    } else {
        Some(out)
    }
}
fn archive_err(f: &Path, e: impl std::fmt::Display) -> CompatError {
    archive_err_msg(f, &e.to_string())
}
fn archive_err_msg(f: &Path, s: &str) -> CompatError {
    CompatError::InvalidArchive {
        file: f.to_path_buf(),
        reason: s.to_owned(),
    }
}

fn report_compression_exceeded(decompressed: u64, compressed: u64, maximum: u32) -> bool {
    if maximum == 0 {
        return decompressed > 0;
    }
    decompressed > compressed.saturating_mul(u64::from(maximum))
}

struct TemporaryCleaner(PathBuf);
impl Drop for TemporaryCleaner {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct SnapshotsCleaner {
    paths: Vec<PathBuf>,
    preserve: bool,
}

impl Drop for SnapshotsCleaner {
    fn drop(&mut self) {
        if !self.preserve {
            for path in &self.paths {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

fn build_vm_definitions(e: Option<&PackageSet>) -> Vec<crate::python_bridge::DefinitionVm> {
    let Some(e) = e else { return Vec::new() };
    let mut group = BTreeMap::<String, crate::python_bridge::DefinitionVm>::new();
    let by_package: BTreeMap<_, _> = e
        .packages
        .iter()
        .map(|package| (package.state.name.as_str(), package))
        .collect();
    let mut ordered_packages: Vec<_> = e.packages.iter().collect();
    ordered_packages.sort_by(|a, b| a.state.name.cmp(&b.state.name));
    for p in ordered_packages {
        if p.state.status != PackageStatus::Active {
            continue;
        }
        let (Some(meta), Some(q)) = (&p.meta, &p.package) else {
            continue;
        };
        if !meta.components.iter().any(|c| matches!(&c.kind,crate::meta_package::ComponentKind::Application(a) if a.language==crate::meta_package::ApplicationLanguage::Python)) { continue; }
        let config = meta
            .python
            .clone()
            .unwrap_or(crate::meta_package::ConfigPython {
                vm_name: meta.name.clone(),
                callback_model: crate::meta_package::CallbackModel::Threading,
            });
        let py = q.folder().join("python");
        if !py.is_dir() {
            continue;
        }
        let vm = group.entry(config.vm_name.clone()).or_insert_with(|| {
            crate::python_bridge::DefinitionVm {
                name: config.vm_name.clone(),
                packages: Vec::new(),
                python_path: Vec::new(),
                callback_model: config.callback_model,
                components: Vec::new(),
                command: None,
            }
        });
        vm.packages.push(p.state.name.clone());
        if let Ok(x) = fs::canonicalize(py) {
            vm.python_path.push(x)
        }
        for c in &meta.components {
            if let crate::meta_package::ComponentKind::Application(a) = &c.kind
                && a.language == crate::meta_package::ApplicationLanguage::Python
            {
                vm.components.push(crate::python_bridge::PythonComponent {
                    package: p.state.name.clone(),
                    component: c.name.clone(),
                    class_name: a.class_name.clone(),
                    startup_phase: a.startup_phase.clone(),
                })
            }
        }
    }
    for vm in group.values_mut() {
        vm.packages.sort();
        vm.packages.dedup();
        let mut python_paths: BTreeSet<_> = vm.python_path.iter().cloned().collect();
        let base = vm.packages.clone();
        for n in base {
            if let Some(p) = by_package.get(n.as_str())
                && let Some(m) = &p.meta
            {
                for d in &m.required_packages {
                    if let Some(q) = by_package
                        .get(d.name.as_str())
                        .filter(|q| q.state.status == PackageStatus::Active)
                        .and_then(|q| q.package.as_ref())
                    {
                        let path = q.folder().join("python");
                        if path.is_dir()
                            && let Ok(x) = fs::canonicalize(path)
                            && python_paths.insert(x.clone())
                        {
                            vm.python_path.push(x)
                        }
                    }
                }
            }
        }
        if vm.callback_model == crate::meta_package::CallbackModel::Multiprocessing {
            vm.callback_model = crate::meta_package::CallbackModel::Threading;
        }
    }
    group.into_values().collect()
}

fn compute_vms(old: &PackageSet, new: &PackageSet, report: &mut ReloadReport) {
    let vm_names = |e: &PackageSet| -> BTreeMap<String, BTreeSet<String>> {
        let mut outcome = BTreeMap::new();
        for p in &e.packages {
            if p.state.status != PackageStatus::Active {
                continue;
            }
            let Some(name) = p.state.vm.as_ref() else {
                continue;
            };
            outcome
                .entry(name.clone())
                .or_insert_with(BTreeSet::new)
                .insert(p.state.name.clone());
        }
        outcome
    };
    let a = vm_names(old);
    let b = vm_names(new);
    for n in b.keys() {
        if !a.contains_key(n) {
            report.vm_to_launch.push(n.clone());
        }
    }
    for n in a.keys() {
        if !b.contains_key(n) {
            report.vm_to_stop.push(n.clone());
        }
    }
    for (vm, anciens_membres) in &a {
        let Some(nouveaux_membres) = b.get(vm) else {
            continue;
        };
        let composition_modified = anciens_membres != nouveaux_membres;
        let modified_content = anciens_membres
            .iter()
            .chain(nouveaux_membres)
            .any(|p| report.modifies.contains(p));
        if composition_modified || modified_content {
            report.vm_to_relaunch.push(vm.clone());
        }
    }
    for p in &old.packages {
        if report.removed_entries.contains(&p.state.name)
            && let Some(vm) = &p.state.vm
        {
            let remains = new.packages.iter().any(|n| n.state.vm.as_ref() == Some(vm));
            if !remains && !report.vm_to_stop.contains(vm) {
                report.vm_to_stop.push(vm.clone());
            }
        }
    }
    report.vm_to_launch.sort();
    report.vm_to_stop.sort();
    report.vm_to_relaunch.sort();
}

fn truncate_text(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max.min(s.len());
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn compare_sets(
    a: &PackageSet,
    b: &PackageSet,
    prior: &PackageFingerprints,
) -> Result<ReloadReport, CompatError> {
    let my: BTreeMap<_, _> = a
        .packages
        .iter()
        .map(|p| (p.state.name.as_str(), p))
        .collect();
    let mb: BTreeMap<_, _> = b
        .packages
        .iter()
        .map(|p| (p.state.name.as_str(), p))
        .collect();
    let mut r = ReloadReport::default();
    for n in mb.keys() {
        if !my.contains_key(n) {
            r.added_items.push((*n).to_owned());
        } else if prior.get(*n).cloned().unwrap_or_default() == fingerprint_package(mb[n])? {
            r.unchanged_list.push((*n).to_owned());
        } else {
            r.modifies.push((*n).to_owned());
        }
    }
    for n in my.keys() {
        if !mb.contains_key(n) {
            r.removed_entries.push((*n).to_owned());
        }
    }
    Ok(r)
}

fn relative_package_key(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn cleanup_stale_snapshots(state_directory: &Path, active_sets: &[std::sync::Arc<PackageSet>]) {
    let base = state_directory.join("paquets");
    let Ok(pkg_entries) = fs::read_dir(&base) else {
        return;
    };
    let mut kept_dirs = Vec::new();
    for set in active_sets {
        for loaded in &set.packages {
            kept_dirs.push(loaded.state.origin.clone());
            if let Some(pkg) = &loaded.package {
                kept_dirs.push(pkg.folder().to_path_buf());
            }
        }
    }
    for pkg_entry in pkg_entries.flatten() {
        let pkg_dir = pkg_entry.path();
        if !pkg_dir.is_dir() {
            continue;
        }
        let Ok(children) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        for child in children.flatten() {
            let child_path = child.path();
            let is_snapshot = child_path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".snapshot-"));
            if !is_snapshot {
                continue;
            }
            let still_used = kept_dirs.iter().any(|k| k.starts_with(&child_path));
            if !still_used {
                let _ = fs::remove_dir_all(&child_path);
            }
        }
    }
}

fn fingerprint_package(p: &LoadedPackage) -> Result<PackageContent, CompatError> {
    let mut v = Vec::new();
    if let Some(q) = &p.package {
        let root = q.folder();
        let descriptor = root.join(DESCRIPTOR_FILE);
        v.push((
            relative_package_key(root, &descriptor),
            fingerprint_file(&descriptor)?,
        ));
        for f in q.yang_models() {
            v.push((relative_package_key(root, f), fingerprint_file(f)?));
        }
        for t in q.templates() {
            v.push((
                relative_package_key(root, t.file()),
                fingerprint_file(t.file())?,
            ));
        }
        let py = root.join("python");
        let mut count = 0;
        browse_files(&py, &mut count, &mut |f| {
            v.push((relative_package_key(root, f), fingerprint_file(f)?));
            Ok(())
        })?;
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}

fn schema_modified(
    b: &PackageSet,
    prior: &SchemaFingerprints,
) -> Result<Option<(String, String)>, CompatError> {
    let mut seen_items = BTreeSet::new();
    for new in &b.packages {
        let Some(q) = new.package.as_ref() else {
            continue;
        };
        for f in q.yang_models() {
            let Some(name) = f.file_stem() else {
                continue;
            };
            let module = name.to_string_lossy().into_owned();
            let key = (new.state.name.clone(), module.clone());
            seen_items.insert(key.clone());
            if let Some(old) = prior.get(&key)
                && *old != fingerprint_file(f)?
            {
                return Ok(Some((new.state.name.clone(), module)));
            }
        }
    }
    let active_packages: BTreeSet<_> = b
        .packages
        .iter()
        .filter(|p| p.state.status == PackageStatus::Active && p.package.is_some())
        .map(|p| p.state.name.as_str())
        .collect();
    Ok(prior
        .keys()
        .find(|key| active_packages.contains(key.0.as_str()) && !seen_items.contains(*key))
        .map(|(package, module)| (package.clone(), module.clone())))
}

impl Loader {
    fn prepare(
        &self,
        paths: &[PathBuf],
        isolate_archives: bool,
        snapshots: &mut Vec<PathBuf>,
    ) -> Result<std::sync::Arc<PackageSet>, CompatError> {
        let mut sources = Vec::new();
        let mut archived_errors = Vec::new();
        let mut count_entries = 0usize;
        let maximum_entries = self.config.archive_limits.max_files as usize;
        for path in paths {
            count_entries = count_entries.saturating_add(1);
            if count_entries > maximum_entries {
                return Err(CompatError::LimitExceeded {
                    file: path.clone(),
                    limit: "fichiers-paquet".to_owned(),
                    maximum: maximum_entries as u64,
                });
            }
            let md = fs::metadata(path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    CompatError::MissingPackage {
                        folder: path.clone(),
                    }
                } else {
                    io_compat(path, e)
                }
            })?;
            if md.is_file() {
                match self.extract_archive(path, isolate_archives, snapshots) {
                    Ok(source) => sources.push(source),
                    Err(error) => archived_errors.push(error),
                }
            } else if md.is_dir() {
                if path.join(DESCRIPTOR_FILE).is_file() {
                    sources.push(path.clone());
                } else {
                    let rd = fs::read_dir(path).map_err(|e| io_compat(path, e))?;
                    let mut entries = Vec::new();
                    for entry in rd {
                        let entry = entry.map_err(|e| io_compat(path, e))?;
                        count_entries = count_entries.saturating_add(1);
                        if count_entries > maximum_entries {
                            return Err(CompatError::LimitExceeded {
                                file: entry.path(),
                                limit: "fichiers-paquet".to_owned(),
                                maximum: maximum_entries as u64,
                            });
                        }
                        let path = entry.path();
                        if path.is_dir() {
                            entries.push(path);
                        }
                    }
                    entries.sort();
                    sources.extend(entries);
                }
            } else {
                return Err(CompatError::MissingPackage {
                    folder: path.clone(),
                });
            }
        }
        if sources.is_empty()
            && let Some(error) = archived_errors.into_iter().next()
        {
            return Err(error);
        }
        let mut loads = Vec::new();
        let mut metas = BTreeMap::<String, crate::meta_package::MetaPackage>::new();
        let mut sources_by_name = BTreeMap::<String, PathBuf>::new();
        let mut doubled = BTreeMap::<String, Vec<PathBuf>>::new();
        for source in &sources {
            let meta = crate::meta_package::read_package_directory(source);
            match meta {
                Ok(m) => {
                    doubled
                        .entry(m.name.clone())
                        .or_default()
                        .push(source.clone());
                    sources_by_name
                        .entry(m.name.clone())
                        .or_insert_with(|| source.clone());
                    metas.entry(m.name.clone()).or_insert(m);
                }
                Err(e) => loads.push(load_error(source, e)),
            }
        }
        for (name, paths) in &doubled {
            if paths.len() > 1 {
                for p in paths {
                    loads.push(load_error(
                        p,
                        CompatError::DuplicatedPackage {
                            name: name.clone(),
                            paths: paths.clone(),
                        },
                    ));
                }
            }
        }
        let names: BTreeSet<String> = doubled
            .iter()
            .filter(|(_, v)| v.len() == 1)
            .map(|(n, _)| n.clone())
            .collect();
        let mut dependents = BTreeMap::<String, BTreeSet<String>>::new();
        let mut indegres = BTreeMap::<String, usize>::new();
        for name in &names {
            let dependencies: BTreeSet<_> = metas[name]
                .required_packages
                .iter()
                .map(|d| d.name.clone())
                .filter(|d| names.contains(d))
                .collect();
            indegres.insert(name.clone(), dependencies.len());
            for dependency in dependencies {
                dependents
                    .entry(dependency)
                    .or_default()
                    .insert(name.clone());
            }
        }
        let mut ready_items: BTreeSet<_> = indegres
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(name, _)| name.clone())
            .collect();
        let mut order = Vec::with_capacity(names.len());
        while let Some(name) = ready_items.pop_first() {
            order.push(name.clone());
            if let Some(paquets_dependants) = dependents.get(&name) {
                for dependent in paquets_dependants {
                    if let Some(degree) = indegres.get_mut(dependent) {
                        *degree = degree.saturating_sub(1);
                        if *degree == 0 {
                            ready_items.insert(dependent.clone());
                        }
                    }
                }
            }
        }
        let remaining_entries: BTreeSet<_> = indegres
            .iter()
            .filter(|(_, degree)| **degree > 0)
            .map(|(name, _)| name.clone())
            .collect();
        // Iterative Kosaraju: the Kahn sort has already removed the acyclic components.
        // The remaining SCCs distinguish the true cycle members from the dependents, and
        // also find the cycles that intersect in a dense dependency graph.
        let mut dependencies_remaining = BTreeMap::<String, Vec<String>>::new();
        let mut dependents_remaining = BTreeMap::<String, Vec<String>>::new();
        for name in &remaining_entries {
            let mut ds: Vec<_> = metas[name]
                .required_packages
                .iter()
                .map(|d| d.name.clone())
                .filter(|d| remaining_entries.contains(d))
                .collect();
            ds.sort();
            ds.dedup();
            for dependency in &ds {
                dependents_remaining
                    .entry(dependency.clone())
                    .or_default()
                    .push(name.clone());
            }
            dependencies_remaining.insert(name.clone(), ds);
        }
        for dependents in dependents_remaining.values_mut() {
            dependents.sort();
            dependents.dedup();
        }

        let mut visits = HashSet::new();
        let mut order_end = Vec::with_capacity(remaining_entries.len());
        for root in &remaining_entries {
            if !visits.insert(root.clone()) {
                continue;
            }
            let mut stack = vec![(root.clone(), 0usize)];
            while let Some((name, index)) = stack.last_mut() {
                let neighbor = dependencies_remaining[name].get(*index).cloned();
                if let Some(dependency) = neighbor {
                    *index = index.saturating_add(1);
                    if visits.insert(dependency.clone()) {
                        stack.push((dependency, 0));
                    }
                } else if let Some((terminated, _)) = stack.pop() {
                    order_end.push(terminated);
                }
            }
        }

        visits.clear();
        let mut cycles = BTreeSet::new();
        for root in order_end.iter().rev() {
            if !visits.insert(root.clone()) {
                continue;
            }
            let mut component_part = Vec::new();
            let mut stack = vec![root.clone()];
            while let Some(name) = stack.pop() {
                component_part.push(name.clone());
                if let Some(neighbors) = dependents_remaining.get(&name) {
                    for neighbor in neighbors {
                        if visits.insert(neighbor.clone()) {
                            stack.push(neighbor.clone());
                        }
                    }
                }
            }
            let simple_loop = component_part.len() == 1
                && dependencies_remaining
                    .get(&component_part[0])
                    .is_some_and(|ds| ds.contains(&component_part[0]));
            if component_part.len() > 1 || simple_loop {
                cycles.extend(component_part);
            }
        }
        order.extend(order_end);
        let mut active_items = Vec::new();
        let mut failed_packages = std::collections::HashSet::<String>::new();
        for n in order {
            let Some(meta_lue) = metas.get(&n) else {
                continue;
            };
            let mut m = meta_lue.clone();
            let Some(source) = sources_by_name.get(&n).cloned() else {
                continue;
            };
            let mut e = if cycles.contains(&n) {
                Some(CompatError::DependencyCycle {
                    packages: cycles.iter().cloned().collect(),
                })
            } else {
                None
            };
            if e.is_none() {
                for d in &m.required_packages {
                    if !names.contains(&d.name) {
                        e = Some(CompatError::MissingDependency {
                            package: n.clone(),
                            required: d.name.clone(),
                        });
                        break;
                    }
                    if let Some(dep_item) = metas.get(&d.name) {
                        let v = dep_item.version.text();
                        if d.version_min.as_ref().is_some_and(|x| {
                            crate::meta_package::compare_versions(v, x.text())
                                .is_ok_and(|o| o.is_lt())
                        }) {
                            e = Some(CompatError::RequiredVersionIncompatible {
                                package: n.clone(),
                                required: d.name.clone(),
                                found_entry: v.to_owned(),
                                constraint: format!(
                                    "min-version {}",
                                    d.version_min
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .unwrap_or_default()
                                ),
                            });
                            break;
                        }
                        if d.version_max.as_ref().is_some_and(|x| {
                            crate::meta_package::compare_versions(v, x.text())
                                .is_ok_and(|o| o.is_gt())
                        }) {
                            e = Some(CompatError::RequiredVersionIncompatible {
                                package: n.clone(),
                                required: d.name.clone(),
                                found_entry: v.to_owned(),
                                constraint: format!(
                                    "max-version {}",
                                    d.version_max
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .unwrap_or_default()
                                ),
                            });
                            break;
                        }
                    }
                    if failed_packages.contains(&d.name) {
                        e = Some(CompatError::MissingDependency {
                            package: n.clone(),
                            required: d.name.clone(),
                        });
                        break;
                    }
                }
            }
            if e.is_none() {
                let v = &self.config.emulated_ncs_version;
                if crate::meta_package::Version::parse(v).is_err()
                    || m.ncs_min_version.iter().any(|x| {
                        crate::meta_package::compare_versions(v, x.text()).is_ok_and(|o| o.is_lt())
                    })
                    || m.ncs_max_version.iter().any(|x| {
                        crate::meta_package::compare_versions(v, x.text()).is_ok_and(|o| o.is_gt())
                    })
                {
                    e = Some(CompatError::VersionNcsIncompatible {
                        package: n.clone(),
                        min: m.ncs_min_version.iter().map(ToString::to_string).collect(),
                        max: m.ncs_max_version.iter().map(ToString::to_string).collect(),
                        emulated: v.clone(),
                    });
                }
            }
            let mut components = Vec::new();
            for c in &m.components {
                let (kind, class_name, status, profile, error) =
                    classify_component(&n, c, &self.ned_to_profile);
                if e.is_none()
                    && error.is_some()
                    && matches!(kind, crate::meta_package::ComponentKind::Ned(_))
                { /* NED remains a component-only error */
                }
                components.push(ComponentState {
                    name: c.name.clone(),
                    kind: kind.clone(),
                    class_name,
                    status,
                    profile,
                    error,
                });
            }
            let mut warnings = Vec::new();
            if source.file_name().and_then(|value| value.to_str()) != Some(m.name.as_str()) {
                warnings.push("package folder name differs from metadata name".to_owned());
            }
            if m.mode_templates == crate::meta_package::TemplateLoadingMode::Strict
                && !metas.values().any(|loaded_meta| {
                    loaded_meta.components.iter().any(|component| {
                        matches!(
                            &component.kind,
                            crate::meta_package::ComponentKind::Ned(ned)
                                if ned.kind == crate::meta_package::NedKind::Netconf
                                    && ned.ned_id.as_ref().is_some_and(|id| m.supported_ned_id(id))
                        )
                    })
                })
                && !m.ned_id_supported.iter().any(|id| {
                    self.ned_to_profile
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains_key(id)
                })
            {
                m.mode_templates = crate::meta_package::TemplateLoadingMode::Releases;
            }
            if source.parent().and_then(Path::parent)
                == Some(self.config.state_directory.join("paquets").as_path())
                && source
                    .parent()
                    .and_then(Path::file_name)
                    .and_then(|x| x.to_str())
                    .is_some_and(|archive_nom| archive_nom != n)
            {
                warnings.push("archive name differs from the metadata name".to_owned());
            }
            if m.python.as_ref().is_some_and(|p| {
                p.callback_model == crate::meta_package::CallbackModel::Multiprocessing
            }) {
                warnings.push("multiprocessing reduced to threading".to_owned());
            }
            if m.components
                .iter()
                .any(|c| matches!(&c.kind, crate::meta_package::ComponentKind::Upgrade(_)))
            {
                warnings.push("upgrade component recognized but not run".to_owned());
            }
            if e.is_none() && !source.join(YANG_FOLDER).is_dir() {
                e = Some(CompatError::YangSourceAbsent { package: n.clone() });
            }
            let package = if e.is_none() {
                let yang_limit = self.config.yang_file_max_mib.saturating_mul(1024 * 1024);
                match verify_package_bounds(&source, yang_limit)
                    .and_then(|_| Package::do_load(&source))
                {
                    Ok(p) => Some(p),
                    Err(err) => {
                        e = Some(err);
                        None
                    }
                }
            } else {
                None
            };
            if e.is_some() {
                failed_packages.insert(n.clone());
            }
            let state = PackageState {
                name: n.clone(),
                version: m.version.to_string(),
                origin: source.clone(),
                status: if e.is_some() {
                    PackageStatus::Error
                } else {
                    PackageStatus::Active
                },
                error: e.clone(),
                warnings,
                components,
                vm: if m.components.iter().any(|c| matches!(&c.kind,crate::meta_package::ComponentKind::Application(a) if a.language==crate::meta_package::ApplicationLanguage::Python)) && source.join("python").is_dir() { Some(m.python.as_ref().map_or_else(||m.name.clone(),|p|p.vm_name.clone())) } else { None },
            };
            if let Some(p) = &package
                && !m.components.iter().any(|component| {
                    matches!(component.kind, crate::meta_package::ComponentKind::Ned(_))
                })
            {
                active_items.push((n.clone(), m.clone(), p.clone()));
            }
            loads.push(LoadedPackage {
                state,
                meta: Some(m.clone()),
                package,
            });
        }
        let mut accepted = Vec::new();
        let mut valid = vec![true; active_items.len()];
        let package_indices: std::collections::HashMap<_, _> = active_items
            .iter()
            .enumerate()
            .map(|(index, item)| (item.0.as_str(), index))
            .collect();
        for (index, item) in active_items.iter().enumerate() {
            if let Some(dep) = item.1.required_packages.iter().find(|d| {
                failed_packages.contains(&d.name)
                    || package_indices
                        .get(d.name.as_str())
                        .is_some_and(|&di| !valid[di])
            }) {
                let error = CompatError::MissingDependency {
                    package: item.0.clone(),
                    required: dep.name.clone(),
                };
                if let Some(loaded) = loads.iter_mut().find(|loaded| loaded.state.name == item.0) {
                    loaded.state.status = PackageStatus::Error;
                    loaded.state.error = Some(error);
                    loaded.package = None;
                    loaded.state.vm = None;
                }
                valid[index] = false;
                failed_packages.insert(item.0.clone());
                continue;
            }
            let search_dirs =
                package_yang_search_dirs(&active_items, &valid, &package_indices, index);
            let validation = validate_package_yang(&self.config.ncs_models, &search_dirs, item);
            match validation {
                Ok(()) => {}
                Err(error) => {
                    if let Some(loaded) =
                        loads.iter_mut().find(|loaded| loaded.state.name == item.0)
                    {
                        loaded.state.status = PackageStatus::Error;
                        loaded.state.error = Some(error);
                        loaded.package = None;
                        loaded.state.vm = None;
                    }
                    valid[index] = false;
                    failed_packages.insert(item.0.clone());
                }
            }
        }
        accepted.extend(
            active_items
                .into_iter()
                .enumerate()
                .filter_map(|(index, item)| valid[index].then_some(item)),
        );
        let (context, demoted) = compile_context(&self.config.ncs_models, &accepted)?;
        for (pkg_name, err) in demoted {
            failed_packages.insert(pkg_name.clone());
            if let Some(loaded) = loads.iter_mut().find(|l| l.state.name == pkg_name) {
                loaded.state.status = PackageStatus::Error;
                loaded.state.error = Some(err);
                loaded.package = None;
                loaded.state.vm = None;
            }
        }
        loads.sort_by_key(|a| a.state.status == PackageStatus::Error);
        let mut ned_schemas = BTreeMap::new();
        for loaded in &mut loads {
            let Some(meta) = loaded.meta.as_ref() else {
                continue;
            };
            let Some(package) = loaded.package.as_ref() else {
                continue;
            };
            let mut package_error = None;
            for component in &meta.components {
                let crate::meta_package::ComponentKind::Ned(ned) = &component.kind else {
                    continue;
                };
                if ned.kind != crate::meta_package::NedKind::Netconf {
                    let has_supported_component = loaded.state.components.iter().any(|state| {
                        !matches!(state.kind, crate::meta_package::ComponentKind::Ned(_))
                            && state.status == ComponentStatus::Active
                    });
                    if !has_supported_component {
                        package_error = Some(CompatError::UnsupportedComponent {
                            package: loaded.state.name.clone(),
                            component: component.name.clone(),
                            kind: component.kind.label().to_owned(),
                        });
                    }
                    break;
                }
                let Some(identity) = &ned.ned_id else {
                    package_error = Some(CompatError::NedWithoutProfile {
                        package: loaded.state.name.clone(),
                        ned_id: String::new(),
                    });
                    break;
                };
                match compile_ned_schema(&self.config.ncs_models, identity, package) {
                    Ok(schema) => {
                        ned_schemas.insert(identity.clone(), schema);
                    }
                    Err(error) => {
                        package_error = Some(error);
                        break;
                    }
                }
            }
            if let Some(error) = package_error {
                loaded.state.status = PackageStatus::Error;
                loaded.state.error = Some(error.clone());
                loaded.package = None;
                loaded.state.vm = None;
                failed_packages.insert(loaded.state.name.clone());
                if let Some(component) = loaded.state.components.iter_mut().find(|component| {
                    matches!(component.kind, crate::meta_package::ComponentKind::Ned(_))
                }) {
                    component.status = ComponentStatus::NotSupported;
                    component.error = Some(error);
                }
            }
        }
        loop {
            let mut cascaded = false;
            for loaded in &mut loads {
                if loaded.state.status != PackageStatus::Active {
                    continue;
                }
                let Some(meta) = loaded.meta.as_ref() else {
                    continue;
                };
                if let Some(dep) = meta
                    .required_packages
                    .iter()
                    .find(|d| failed_packages.contains(&d.name))
                {
                    let dep_name = dep.name.clone();
                    loaded.state.status = PackageStatus::Error;
                    loaded.state.error = Some(CompatError::MissingDependency {
                        package: loaded.state.name.clone(),
                        required: dep_name,
                    });
                    loaded.package = None;
                    loaded.state.vm = None;
                    failed_packages.insert(loaded.state.name.clone());
                    cascaded = true;
                }
            }
            if !cascaded {
                break;
            }
        }
        loads.sort_by_key(|package| package.state.status == PackageStatus::Error);
        Ok(std::sync::Arc::new(PackageSet {
            packages: loads,
            yang_context: context,
            ned_schemas,
            emulated_ncs_version: self.config.emulated_ncs_version.clone(),
        }))
    }

    /// Extracts one package archive (`.tar`, `.tar.gz`, `.tgz`) under the state directory and
    /// returns the package root, applying the safety limits of [`ArchiveLimits`] (unsafe paths,
    /// links, special files, duplicates, sizes, compression ratio).
    ///
    /// This is the entry the loader uses for every archive; it is public so that the archive
    /// reader can be fuzzed and tested on its own.
    ///
    /// # Errors
    ///
    /// `InvalidArchive`, `LimitExceeded`, `Io`.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_compat::loader::{ConfigLoader, Loader};
    ///
    /// # fn main() -> Result<(), nos_compat::errors::CompatError> {
    /// let loader = Loader::new(ConfigLoader::default());
    /// let _root = loader.extract_package_archive(Path::new("my-package-1.0.tar.gz"))?;
    /// # Ok(()) }
    /// ```
    pub fn extract_package_archive(&self, file: &Path) -> Result<PathBuf, CompatError> {
        self.extract_archive(file, false, &mut Vec::new())
    }

    fn extract_archive(
        &self,
        file: &Path,
        isolate: bool,
        snapshots: &mut Vec<PathBuf>,
    ) -> Result<PathBuf, CompatError> {
        let name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let parsed = crate::meta_package::parse_archive_name(name)?;
        let meta = fs::metadata(file).map_err(|e| io_compat(file, e))?;
        if meta.len() > self.config.archive_limits.max_total_size {
            return Err(CompatError::LimitExceeded {
                file: file.to_path_buf(),
                limit: "taille-archive".to_owned(),
                maximum: self.config.archive_limits.max_total_size,
            });
        }
        let base = self.config.state_directory.join("paquets");
        fs::create_dir_all(&base).map_err(|e| io_compat(&base, e))?;
        let dst = base.join(&parsed.name);
        static SEQUENCE_EXTRACTION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let sequence = SEQUENCE_EXTRACTION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffix = format!("{}-{sequence}", std::process::id());
        let tmp = base.join(format!(".{}.tmp-{suffix}", parsed.name));
        let backup = base.join(format!(".{}.bak-{suffix}", parsed.name));
        fs::create_dir(&tmp).map_err(|e| io_compat(&tmp, e))?;
        let _guard = TemporaryCleaner(tmp.clone());
        let compressed_size = meta.len().max(1);
        let input = fs::File::open(file).map_err(|e| io_compat(file, e))?;
        let reader: Box<dyn std::io::Read> = if name.ends_with(".gz") || name.ends_with(".tgz") {
            Box::new(flate2::read::GzDecoder::new(input))
        } else {
            Box::new(input)
        };
        let mut archive = tar::Archive::new(reader);
        let entries = archive.entries().map_err(|e| archive_err(file, e))?;
        let mut seen = HashSet::new();
        let mut root_archive = None;
        let mut total = 0u64;
        let mut count = 0u32;
        for entry in entries {
            let entry = entry.map_err(|e| archive_err(file, e))?;
            let path = entry.path().map_err(|e| archive_err(file, e))?.into_owned();
            let rel = validate_archive_path(&path, self.config.archive_limits.max_depth)
                .ok_or_else(|| archive_err_msg(file, "unsafe path"))?;
            if root_archive.is_none() {
                root_archive = rel
                    .components()
                    .next()
                    .map(|c| PathBuf::from(c.as_os_str()));
            }
            if !seen.insert(rel.clone()) {
                return Err(archive_err_msg(file, "duplicate entry"));
            }
            count = count.saturating_add(1);
            if count > self.config.archive_limits.max_files {
                return Err(CompatError::LimitExceeded {
                    file: file.to_path_buf(),
                    limit: "fichiers-archive".to_owned(),
                    maximum: self.config.archive_limits.max_files as u64,
                });
            }
            let h = entry.header();
            let ty = h.entry_type();
            if !(ty.is_file() || ty.is_dir()) {
                return Err(archive_err_msg(file, "link or special file"));
            }
            let mode = h.mode().unwrap_or(0);
            if mode & 0o7000 != 0 {
                return Err(archive_err_msg(file, "special permissions"));
            }
            let size = entry.size();
            if size > self.config.archive_limits.max_file_size {
                return Err(CompatError::LimitExceeded {
                    file: file.to_path_buf(),
                    limit: "taille-fichier-archive".to_owned(),
                    maximum: self.config.archive_limits.max_file_size,
                });
            }
            total = total.saturating_add(size);
            if total > self.config.archive_limits.max_total_size {
                return Err(CompatError::LimitExceeded {
                    file: file.to_path_buf(),
                    limit: "taille-archive".to_owned(),
                    maximum: self.config.archive_limits.max_total_size,
                });
            }
            let out = tmp.join(&rel);
            if ty.is_dir() {
                fs::create_dir_all(&out).map_err(|e| io_compat(&out, e))?;
                #[cfg(unix)]
                fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                    .map_err(|e| io_compat(&out, e))?;
            } else {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent).map_err(|e| io_compat(parent, e))?;
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&out)
                    .map_err(|e| io_compat(&out, e))?;
                #[cfg(unix)]
                fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                    .map_err(|e| io_compat(&out, e))?;
                let copies = std::io::copy(
                    &mut std::io::Read::take(entry, size.saturating_add(1)),
                    &mut f,
                )
                .map_err(|e| io_compat(&out, e))?;
                if copies != size {
                    return Err(archive_err_msg(file, "file size truncated"));
                }
            }
        }
        if report_compression_exceeded(
            total,
            compressed_size,
            self.config.archive_limits.max_report_compression,
        ) {
            return Err(CompatError::LimitExceeded {
                file: file.to_path_buf(),
                limit: "rapport-compression".to_owned(),
                maximum: u64::from(self.config.archive_limits.max_report_compression),
            });
        }
        let destination = if isolate {
            fs::create_dir_all(&dst).map_err(|e| io_compat(&dst, e))?;
            let revision = dst.join(format!(".snapshot-{suffix}"));
            snapshots.push(revision.clone());
            revision
        } else {
            dst.clone()
        };
        if !isolate && dst.exists() {
            fs::rename(&dst, &backup).map_err(|e| io_compat(&dst, e))?;
        }
        if let Err(e) = fs::rename(&tmp, &destination) {
            if !isolate && backup.exists() {
                let _ = fs::rename(&backup, &dst);
            }
            return Err(io_compat(&dst, e));
        }
        if !isolate && backup.exists() {
            let _ = fs::remove_dir_all(&backup);
        }
        let root = destination.join(root_archive.unwrap_or_else(|| PathBuf::from(&parsed.name)));
        Ok(if root.is_dir() { root } else { destination })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempFolder(PathBuf);

    impl TempFolder {
        fn new() -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let instant = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!("nos-wp312-{instant}-{n}"));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("creating the test folder");
            Self(path)
        }
    }

    impl Drop for TempFolder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn package(name: &str, dependencies: &[&str]) -> Package {
        Package::new(
            name,
            None,
            PathBuf::from(name),
            dependencies.iter().map(|s| (*s).to_owned()).collect(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
    }

    // exigence: NSO-PKG-META-01
    #[test]
    fn descriptor_ignores_unexpected_tags() {
        let xml = "<ncs-package><extra><name>faux</name></extra><name>paquet</name><package-version>2.0</package-version><ailleurs><package-version>3.0</package-version></ailleurs></ncs-package>";
        let outcome = parse_descriptor(xml, Path::new("package-meta-data.xml"));
        assert!(matches!(outcome, Ok(MetaDescriptor { version: Some(v), .. }) if v == "2.0"));
    }

    // exigence: NSO-TEMPLATE-STRUCTURE-04, NSO-TEMPLATE-STRUCTURE-05
    #[test]
    fn templates_found_in_deep_sub_folders() {
        let temp = TempFolder::new();
        let package_dir = temp.0.join("p1");
        fs::create_dir_all(package_dir.join("templates/a/b")).expect("creating subfolders");
        fs::write(
            package_dir.join(DESCRIPTOR_FILE),
            "<ncs-package><name>p1</name></ncs-package>",
        )
        .expect("writing the descriptor");
        fs::write(package_dir.join("templates/a/b/t.xml"), "<template/>")
            .expect("writing the template");
        let outcome = Package::do_load(&package_dir);
        assert!(matches!(outcome, Ok(ref p) if p.templates().iter().any(|t| t.name() == "a/b/t")));
    }

    // exigence: NSO-PKG-META-07
    #[test]
    fn dependencies_diamond_are_ordered_stably() {
        let order = sort(vec![
            package("a", &["b", "c"]),
            package("c", &["d"]),
            package("b", &["d"]),
            package("d", &[]),
        ]);
        assert!(
            matches!(order, Ok(ref p) if p.iter().map(Package::name).collect::<Vec<_>>() == ["d", "b", "c", "a"])
        );
    }

    // exigence: NSO-TEMPLATE-STRUCTURE-05
    #[test]
    fn template_prefix_escapes_colons_and_backslashes() {
        let packages = [
            Package::new(
                "p:a\\x",
                None,
                PathBuf::new(),
                Vec::new(),
                Vec::new(),
                vec![PackageTemplate::new("t", PathBuf::from("1"))],
                Vec::new(),
            ),
            Package::new(
                "p2",
                None,
                PathBuf::new(),
                Vec::new(),
                Vec::new(),
                vec![PackageTemplate::new("t", PathBuf::from("2"))],
                Vec::new(),
            ),
        ];
        let names = resolve_template_names(&packages);
        assert!(names.contains_key("p\\:a\\\\x:t"));
        assert!(names.contains_key("p2:t"));
        assert!(!names.contains_key("t"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn path_archive_bounded_and_rejects_dangerous_components() {
        assert_eq!(
            validate_archive_path(Path::new("p/src/m.yang"), 3),
            Some(PathBuf::from("p/src/m.yang"))
        );
        assert_eq!(validate_archive_path(Path::new("../hors"), 8), None);
        assert_eq!(validate_archive_path(Path::new("p/a/b/c"), 3), None);
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn report_compression_is_compared_without_overflow() {
        assert!(!report_compression_exceeded(100, 1, 100));
        assert!(report_compression_exceeded(101, 1, 100));
        assert!(report_compression_exceeded(u64::MAX, 1, 2));
    }

    // exigence: NSO-PKG-CHARGEMENT-03
    #[test]
    fn comparison_sets_class_add_remove_and_change() {
        let state = |name: &str| PackageState {
            name: name.to_owned(),
            version: "1".to_owned(),
            origin: PathBuf::new(),
            status: PackageStatus::Active,
            error: None,
            warnings: Vec::new(),
            components: Vec::new(),
            vm: None,
        };
        let old = PackageSet {
            packages: vec![
                LoadedPackage {
                    state: state("reste"),
                    meta: None,
                    package: None,
                },
                LoadedPackage {
                    state: state("retire"),
                    meta: None,
                    package: None,
                },
                LoadedPackage {
                    state: state("change"),
                    meta: None,
                    package: None,
                },
            ],
            yang_context: None,
            ned_schemas: BTreeMap::new(),
            emulated_ncs_version: "6.1.21".to_owned(),
        };
        let new = PackageSet {
            packages: vec![
                LoadedPackage {
                    state: state("reste"),
                    meta: None,
                    package: None,
                },
                LoadedPackage {
                    state: state("change"),
                    meta: None,
                    package: None,
                },
                LoadedPackage {
                    state: state("ajoute"),
                    meta: None,
                    package: None,
                },
            ],
            yang_context: None,
            ned_schemas: BTreeMap::new(),
            emulated_ncs_version: "6.1.21".to_owned(),
        };
        let prior = BTreeMap::from([
            ("reste".to_owned(), Vec::new()),
            ("change".to_owned(), vec![("contenu".to_owned(), 1_u64)]),
        ]);
        let Ok(report) = compare_sets(&old, &new, &prior) else {
            panic!("comparison of valid packages must succeed");
        };
        assert_eq!(report.added_items, ["ajoute"]);
        assert_eq!(report.removed_entries, ["retire"]);
        assert_eq!(report.unchanged_list, ["reste"]);
        assert_eq!(report.modifies, ["change"]);
    }

    // exigence: NSO-PKG-CHARGEMENT-03
    #[tokio::test]
    async fn reload_detected_metadata_modification() {
        let temp = TempFolder::new();
        let package = temp.0.join("p1");
        fs::create_dir_all(package.join("src/yang")).expect("creating the YANG folder");
        let descriptor = |version: &str| {
            format!(
                "<ncs-package xmlns=\"{}\"><name>p1</name><package-version>{version}</package-version></ncs-package>",
                crate::meta_package::META_NAMESPACE
            )
        };
        fs::write(package.join(DESCRIPTOR_FILE), descriptor("1.0"))
            .expect("writing the initial metadata");
        fs::write(
            package.join("src/yang/m.yang"),
            "module m { namespace \"urn:m\"; prefix m; }",
        )
        .expect("writing the YANG module");
        let loader = Loader::new(ConfigLoader {
            state_directory: temp.0.join("etat"),
            ..ConfigLoader::default()
        });
        let load = loader.do_load(std::slice::from_ref(&package)).await;
        assert!(matches!(load, Ok(ref e) if e.packages[0].state.status == PackageStatus::Active));

        fs::write(package.join(DESCRIPTOR_FILE), descriptor("1.1")).expect("updating the metadata");
        let reloading = loader.reload(&ReloadOptions::default()).await;
        assert!(matches!(
            reloading,
            Ok(ref report) if report.published && report.modifies == ["p1"]
        ));
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn archive_limit_files_loaded_and_measured() {
        let root = std::env::current_dir()
            .expect("current directory")
            .join("target/wp611-perf-archive");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("creating the measurement folder");
        let archive = root.join("mon-paquet-1.0.tar");
        let file = fs::File::create(&archive).expect("creating the archive");
        let mut tar = tar::Builder::new(file);
        let add = |tar: &mut tar::Builder<_>, path: &str, content: &[u8], folder: bool| {
            let mut header = tar::Header::new_gnu();
            header.set_path(path).expect("valid tar path");
            header.set_size(content.len() as u64);
            header.set_mode(if folder { 0o755 } else { 0o644 });
            header.set_entry_type(if folder {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            header.set_mtime(0);
            header.set_cksum();
            tar.append(&header, content).expect("writing tar entry");
        };
        add(&mut tar, "mon-paquet/", &[], true);
        add(
            &mut tar,
            "mon-paquet/package-meta-data.xml",
            format!(
                "<ncs-package xmlns=\"{}\"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>",
                crate::meta_package::META_NAMESPACE
            )
            .as_bytes(),
            false,
        );
        add(&mut tar, "mon-paquet/src/", &[], true);
        add(&mut tar, "mon-paquet/src/yang/", &[], true);
        add(
            &mut tar,
            "mon-paquet/src/yang/m.yang",
            b"module m { namespace \"urn:m\"; prefix m; }",
            false,
        );
        add(&mut tar, "mon-paquet/python/", &[], true);
        for index in 0..9_994 {
            add(
                &mut tar,
                &format!("mon-paquet/python/f{index:05}.py"),
                &[],
                false,
            );
        }
        tar.finish().expect("end of tar");
        tar.into_inner().expect("closing the tar");

        let config = ConfigLoader {
            state_directory: root.join("etat"),
            ..ConfigLoader::default()
        };
        let loader = Loader::new(config);
        let start = std::time::Instant::now();
        let outcome = loader.do_load(std::slice::from_ref(&archive)).await;
        let elapsed = start.elapsed();
        let Ok(set) = outcome else {
            panic!("the archive at the limit must be loaded : {outcome:?}");
        };
        println!(
            "loading archive 10000 entries: {:.6} s",
            elapsed.as_secs_f64()
        );
        assert_eq!(set.packages.len(), 1);
        assert_eq!(set.packages[0].state.status, PackageStatus::Active);

        let lower_limit = ConfigLoader {
            state_directory: root.join("etat-limite-9999"),
            archive_limits: ArchiveLimits {
                max_files: 9_999,
                ..ArchiveLimits::default()
            },
            ..ConfigLoader::default()
        };
        let denial = Loader::new(lower_limit)
            .do_load(std::slice::from_ref(&archive))
            .await;
        assert!(matches!(
            denial,
            Err(CompatError::LimitExceeded {
                limit,
                maximum: 9_999,
                ..
            }) if limit == "fichiers-archive"
        ));
        fs::remove_dir_all(&root).expect("cleaning the measurement folder");
    }
}
