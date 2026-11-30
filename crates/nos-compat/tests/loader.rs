//! Locked acceptance tests (WP611T): full loading of NSO packages (components,
//! order, versions, archives, all-or-nothing reloading), against the WP601 contract API (§ 3) and
//! `loader::Loader`.
//!
//! Everything is made by the test in a single temporary folder, deleted at the end:
//!
//! - package metadata, YANG, templates and Python code are authored inline by the test;
//! - the "`ncs` models" are two shells with the provenance header (`tailf-common`,
//!   `tailf-ncs`), written in the testbed folder and given by `ConfigLoader::ncs_models`:
//!   the fixture is self-contained;
//! - the archives (`.tar`, `.tar.gz`, `.tgz`, including hostile ones) are built in memory with
//!   `tar` and `flate2`; the dangerous headers (`..`, absolute path) are written byte by byte;
//!   only compact fixture builders are versioned.
//!
//! No Python process is launched: the loader only describes the VMs.
//!
//! Reading choices (the most cautious):
//!
//! - error names of the contract: `MissingDependency` (and not `PaquetRequisAbsent`); field
//!   `packages` of `DependencyCycle` (and not `cycle`);
//! - `DuplicatedPackage`: the error is accepted either as `Err` of `do_load`, or as error of each
//!   package of this name in the set; in both cases neither of the two is active;
//! - the effective template loading mode is read in `LoadedPackage::meta.mode_templates`;
//! - `PackageState::origin`: only the prefix (the given directory) is tested;
//! - the comparison of packages in archive and in folder covers name, version, status, components,
//!   YANG models and templates.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;
use nos_compat::errors::{CompatError, ReloadReason};
use nos_compat::loader::{
    ArchiveLimits, ComponentStatus, ConfigLoader, LoadedPackage, Loader, PackageSet, PackageState,
    PackageStatus, ReloadOptions, resolve_template_names, template_content,
};
use nos_compat::meta_package::{
    CallbackModel, ComponentKind, META_NAMESPACE, NedIdentity, NedKind, TemplateLoadingMode,
};
use nos_compat::ncs_models::PROVENANCE_HEADER;
use nos_compat::python_bridge::PythonComponent;
use proptest::prelude::*;
use tar::{Builder, EntryType, Header};

// ---------------------------------------------------------------------------------------------
// Testbed: temporary folder, dummy `ncs` models, configuration
// ---------------------------------------------------------------------------------------------

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Unwraps a result with a message that shows the error.
fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("unexpected result: {e:?}"),
    }
}

/// Single temporary folder, deleted (permissions restored) at the end of the test.
struct Bench {
    root: PathBuf,
    external_items: Vec<PathBuf>,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("nos-wp611t-{}-{n}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        ok(fs::create_dir_all(root.join("paquets")));
        ok(fs::create_dir_all(root.join("etat")));
        let ncs = root.join("modeles-ncs");
        ok(fs::create_dir_all(&ncs));
        ok(fs::write(
            ncs.join("tailf-common.yang"),
            format!(
                "{PROVENANCE_HEADER}\nmodule tailf-common {{ namespace \"urn:nos:test:tailf-common\"; prefix tailf; }}\n"
            ),
        ));
        ok(fs::write(
            ncs.join("tailf-ncs.yang"),
            format!(
                "{PROVENANCE_HEADER}\nmodule tailf-ncs {{ namespace \"urn:nos:test:tailf-ncs\"; prefix ncs; }}\n"
            ),
        ));
        Bench {
            root,
            external_items: Vec::new(),
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Default package directory of the testbed.
    fn packages(&self) -> PathBuf {
        self.root.join("paquets")
    }

    fn state(&self) -> PathBuf {
        self.root.join("etat")
    }

    fn config(&self) -> ConfigLoader {
        ConfigLoader {
            emulated_ncs_version: "6.1.21".to_owned(),
            state_directory: self.state(),
            yang_file_max_mib: 256,
            archive_limits: ArchiveLimits::default(),
            ncs_models: Some(self.root.join("modeles-ncs")),
        }
    }

    fn loader(&self) -> Loader {
        Loader::new(self.config())
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        render_writable(&self.root);
        let _ = fs::remove_dir_all(&self.root);
        for e in &self.external_items {
            let _ = fs::remove_dir_all(e);
        }
    }
}

/// Makes a whole tree deletable (permissions 0755 / 0644).
fn render_writable(p: &Path) {
    let Ok(md) = fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                render_writable(&e.path());
            }
        }
    } else if md.is_file() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o644));
    }
}

/// Puts a tree read-only (files 0444, folders 0555).
fn read_only(p: &Path) {
    let Ok(md) = fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                read_only(&e.path());
            }
        }
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o555));
    } else if md.is_file() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o444));
    }
}

/// Snapshot of a tree: relative path -> (folder?, permissions, bytes).
fn snapshot(dir: &Path) -> BTreeMap<String, (bool, u32, Vec<u8>)> {
    fn browse(root: &Path, dir: &Path, m: &mut BTreeMap<String, (bool, u32, Vec<u8>)>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(md) = fs::symlink_metadata(&p) else {
                continue;
            };
            let rel = p
                .strip_prefix(root)
                .map(|r| r.display().to_string())
                .unwrap_or_default();
            let mode = md.permissions().mode() & 0o7777;
            if md.is_dir() {
                m.insert(rel, (true, mode, Vec::new()));
                browse(root, &p, m);
            } else if md.is_file() {
                m.insert(rel, (false, mode, fs::read(&p).unwrap_or_default()));
            } else {
                m.insert(rel, (false, mode, b"autre".to_vec()));
            }
        }
    }
    let mut m = BTreeMap::new();
    browse(dir, dir, &mut m);
    m
}

/// Names (last component) of everything under `dir`, recursively.
fn all_names(dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            names.push(e.file_name().to_string_lossy().into_owned());
            if let Ok(md) = fs::symlink_metadata(e.path())
                && md.is_dir()
            {
                names.extend(all_names(&e.path()));
            }
        }
    }
    names
}

// ---------------------------------------------------------------------------------------------
// Package fabrication
// ---------------------------------------------------------------------------------------------

/// A test package, invented: metadata, YANG, templates, Python code.
#[derive(Clone)]
struct TestPackage {
    name: String,
    version: String,
    ncs_min: Vec<String>,
    ncs_max: Vec<String>,
    vm: Option<String>,
    callpoint: Option<String>,
    required: Vec<(String, Option<String>, Option<String>)>,
    supported: Vec<(String, String)>,
    expressions: Vec<String>,
    components: Vec<String>,
    templates: Vec<(String, String)>,
    yang_extra: String,
    without_yang: bool,
    python: Option<String>,
    others: Vec<(String, Vec<u8>)>,
}

impl TestPackage {
    fn new(name: &str) -> TestPackage {
        TestPackage {
            name: name.to_owned(),
            version: "1.0".to_owned(),
            ncs_min: Vec::new(),
            ncs_max: Vec::new(),
            vm: None,
            callpoint: None,
            required: Vec::new(),
            supported: Vec::new(),
            expressions: Vec::new(),
            components: Vec::new(),
            templates: Vec::new(),
            yang_extra: String::new(),
            without_yang: false,
            python: None,
            others: Vec::new(),
        }
    }

    fn version(mut self, v: &str) -> TestPackage {
        self.version = v.to_owned();
        self
    }

    fn min_ncs(mut self, v: &str) -> TestPackage {
        self.ncs_min.push(v.to_owned());
        self
    }

    fn max_ncs(mut self, v: &str) -> TestPackage {
        self.ncs_max.push(v.to_owned());
        self
    }

    fn vm(mut self, name: &str) -> TestPackage {
        self.vm = Some(name.to_owned());
        self
    }

    fn callpoint(mut self, c: &str) -> TestPackage {
        self.callpoint = Some(c.to_owned());
        self
    }

    fn requires(mut self, name: &str) -> TestPackage {
        self.required.push((name.to_owned(), None, None));
        self
    }

    fn requires_bounds(mut self, name: &str, min: Option<&str>, max: Option<&str>) -> TestPackage {
        self.required.push((
            name.to_owned(),
            min.map(str::to_owned),
            max.map(str::to_owned),
        ));
        self
    }

    fn supported(mut self, space: &str, name: &str) -> TestPackage {
        self.supported.push((space.to_owned(), name.to_owned()));
        self
    }

    fn expression(mut self, e: &str) -> TestPackage {
        self.expressions.push(e.to_owned());
        self
    }

    fn component(mut self, xml: String) -> TestPackage {
        self.components.push(xml);
        self
    }

    fn template(mut self, name: &str, text: &str) -> TestPackage {
        self.templates.push((name.to_owned(), text.to_owned()));
        self
    }

    fn yang_extra(mut self, text: &str) -> TestPackage {
        self.yang_extra = text.to_owned();
        self
    }

    fn without_yang(mut self) -> TestPackage {
        self.without_yang = true;
        self
    }

    fn python(mut self, code: &str) -> TestPackage {
        self.python = Some(code.to_owned());
        self
    }

    fn file(mut self, relative: &str, bytes: &[u8]) -> TestPackage {
        self.others.push((relative.to_owned(), bytes.to_vec()));
        self
    }

    /// Name of the package's YANG module.
    fn module(&self) -> String {
        format!("m-{}", self.name)
    }

    fn meta_xml(&self) -> String {
        let mut x = format!(
            "<ncs-package xmlns=\"{META_NAMESPACE}\">\n  <name>{}</name>\n  <package-version>{}</package-version>\n",
            self.name, self.version
        );
        for v in &self.ncs_min {
            x.push_str(&format!("  <ncs-min-version>{v}</ncs-min-version>\n"));
        }
        for v in &self.ncs_max {
            x.push_str(&format!("  <ncs-max-version>{v}</ncs-max-version>\n"));
        }
        if self.vm.is_some() || self.callpoint.is_some() {
            x.push_str("  <python-package>\n");
            if let Some(vm) = &self.vm {
                x.push_str(&format!("    <vm-name>{vm}</vm-name>\n"));
            }
            if let Some(c) = &self.callpoint {
                x.push_str(&format!("    <callpoint-model>{c}</callpoint-model>\n"));
            }
            x.push_str("  </python-package>\n");
        }
        for (t, _) in &self.templates {
            x.push_str(&format!("  <templates>{t}</templates>\n"));
        }
        for (space, name) in &self.supported {
            x.push_str(&format!(
                "  <supported-ned-id xmlns:n=\"{space}\">n:{name}</supported-ned-id>\n"
            ));
        }
        for e in &self.expressions {
            x.push_str(&format!(
                "  <supported-ned-id-match>{e}</supported-ned-id-match>\n"
            ));
        }
        for (name, min, max) in &self.required {
            x.push_str(&format!("  <required-package>\n    <name>{name}</name>\n"));
            if let Some(m) = min {
                x.push_str(&format!("    <min-version>{m}</min-version>\n"));
            }
            if let Some(m) = max {
                x.push_str(&format!("    <max-version>{m}</max-version>\n"));
            }
            x.push_str("  </required-package>\n");
        }
        for c in &self.components {
            x.push_str(c);
            x.push('\n');
        }
        x.push_str("</ncs-package>\n");
        x
    }

    /// Files of the package, paths relative to its folder.
    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let mut f = vec![(
            "package-meta-data.xml".to_owned(),
            self.meta_xml().into_bytes(),
        )];
        if !self.without_yang {
            let text = format!(
                "module {m} {{\n  namespace \"urn:nos:test:{m}\";\n  prefix p;\n  container c {{\n    leaf x {{ type string; }}\n    {extra}\n  }}\n}}\n",
                m = self.module(),
                extra = self.yang_extra
            );
            f.push((
                format!("src/yang/{}.yang", self.module()),
                text.into_bytes(),
            ));
        }
        for (name, text) in &self.templates {
            let xml = format!(
                "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\"><!-- {text} --></config-template>\n"
            );
            f.push((format!("templates/{name}.xml"), xml.into_bytes()));
        }
        if let Some(code) = &self.python {
            let py = self.name.replace('-', "_");
            f.push((
                format!("python/{py}/__init__.py"),
                code.clone().into_bytes(),
            ));
        }
        for (rel, bytes) in &self.others {
            f.push((rel.clone(), bytes.clone()));
        }
        f
    }

    /// Writes the package under `folder/<name>/`; returns this folder.
    fn write(&self, folder: &Path) -> PathBuf {
        let base = folder.join(&self.name);
        for (rel, bytes) in self.files() {
            let path = base.join(&rel);
            if let Some(parent) = path.parent() {
                ok(fs::create_dir_all(parent));
            }
            ok(fs::write(&path, bytes));
        }
        base
    }

    /// `python/` folder of the package, under `folder`.
    fn folder_python(&self, folder: &Path) -> PathBuf {
        folder.join(&self.name).join("python")
    }
}

/// Python services package, with an application `app-<name>`.
fn app_python(name: &str, vm: Option<&str>) -> TestPackage {
    let py = name.replace('-', "_");
    let p = TestPackage::new(name)
        .component(comp_python(
            &format!("app-{name}"),
            &format!("{py}.main.App"),
        ))
        .python("# v1\n");
    match vm {
        Some(v) => p.vm(v),
        None => p,
    }
}

fn comp_python(name: &str, class_name: &str) -> String {
    format!(
        "  <component>\n    <name>{name}</name>\n    <application>\n      <python-class-name>{class_name}</python-class-name>\n    </application>\n  </component>"
    )
}

fn comp_application_java(name: &str) -> String {
    format!(
        "  <component>\n    <name>{name}</name>\n    <application>\n      <java-class-name>test.App</java-class-name>\n    </application>\n  </component>"
    )
}

fn comp_callback_java(name: &str) -> String {
    format!(
        "  <component>\n    <name>{name}</name>\n    <callback>\n      <java-class-name>test.Rappel</java-class-name>\n    </callback>\n  </component>"
    )
}

fn comp_ned_netconf(name: &str, space: &str, ned: &str) -> String {
    format!(
        "  <component>\n    <name>{name}</name>\n    <ned>\n      <netconf>\n        <ned-id xmlns:n=\"{space}\">n:{ned}</ned-id>\n      </netconf>\n      <device>\n        <vendor>Fictif</vendor>\n      </device>\n    </ned>\n  </component>"
    )
}

fn comp_ned_other(name: &str, kind: &str, space: &str, ned: &str) -> String {
    let java = if kind == "snmp" {
        ""
    } else {
        "<java-class-name>test.Ned</java-class-name>"
    };
    format!(
        "  <component>\n    <name>{name}</name>\n    <ned>\n      <{kind}>\n        <ned-id xmlns:n=\"{space}\">n:{ned}</ned-id>\n        {java}\n      </{kind}>\n    </ned>\n  </component>"
    )
}

// ---------------------------------------------------------------------------------------------
// Helpers for reading the set
// ---------------------------------------------------------------------------------------------

async fn load(bench: &Bench, paths: &[PathBuf]) -> (Loader, Arc<PackageSet>) {
    let c = bench.loader();
    let e = ok(c.do_load(paths).await);
    (c, e)
}

fn package<'a>(e: &'a PackageSet, name: &str) -> Option<&'a LoadedPackage> {
    e.packages.iter().find(|p| p.state.name == name)
}

fn names(e: &PackageSet) -> Vec<String> {
    e.packages.iter().map(|p| p.state.name.clone()).collect()
}

fn status(e: &PackageSet, name: &str) -> Option<PackageStatus> {
    package(e, name).map(|p| p.state.status)
}

fn error_of(e: &PackageSet, name: &str) -> Option<CompatError> {
    package(e, name).and_then(|p| p.state.error.clone())
}

fn all_active(e: &PackageSet) -> bool {
    e.packages
        .iter()
        .all(|p| p.state.status == PackageStatus::Active && p.state.error.is_none())
}

fn template_names(p: &LoadedPackage) -> Vec<String> {
    p.package
        .as_ref()
        .map(|q| q.templates().iter().map(|t| t.name().to_owned()).collect())
        .unwrap_or_default()
}

fn canonical(p: &Path) -> PathBuf {
    fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// Comparable summary of a set (package in archive or in folder).
type Summary = Vec<(
    String,
    String,
    PackageStatus,
    Vec<String>,
    usize,
    Vec<String>,
)>;

fn summary(e: &PackageSet) -> Summary {
    e.packages
        .iter()
        .map(|p| {
            (
                p.state.name.clone(),
                p.state.version.clone(),
                p.state.status,
                p.state.components.iter().map(|c| c.name.clone()).collect(),
                p.package.as_ref().map_or(0, |q| q.yang_models().len()),
                template_names(p),
            )
        })
        .collect()
}

fn vec_text(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------------------------
// Archive fabrication
// ---------------------------------------------------------------------------------------------

type Entry = (Header, Vec<u8>);

/// Header written byte by byte: no path validation (for hostile archives).
fn in_header(path: &str, kind: EntryType, mode: u32, size: u64, link: Option<&str>) -> Header {
    let mut h = Header::new_gnu();
    {
        let old = h.as_old_mut();
        let n = path.len().min(100);
        old.name[..n].copy_from_slice(&path.as_bytes()[..n]);
        if let Some(l) = link {
            let m = l.len().min(100);
            old.linkname[..m].copy_from_slice(&l.as_bytes()[..m]);
        }
    }
    h.set_entry_type(kind);
    h.set_mode(mode);
    h.set_size(size);
    h.set_mtime(0);
    h.set_cksum();
    h
}

fn file_entry(path: &str, bytes: Vec<u8>) -> Entry {
    (
        in_header(path, EntryType::Regular, 0o644, bytes.len() as u64, None),
        bytes,
    )
}

fn folder_entry(path: &str) -> Entry {
    (
        in_header(path, EntryType::Directory, 0o755, 0, None),
        Vec::new(),
    )
}

/// Entries of a package archive: folders then files, under `<name>/`.
fn package_entries(p: &TestPackage) -> Vec<Entry> {
    let mut folders: Vec<String> = vec![format!("{}/", p.name)];
    let mut files = Vec::new();
    for (rel, bytes) in p.files() {
        let complete = format!("{}/{rel}", p.name);
        let mut parts: Vec<&str> = rel.split('/').collect();
        parts.pop();
        let mut current = p.name.clone();
        for part in parts {
            current = format!("{current}/{part}");
            let d = format!("{current}/");
            if !folders.contains(&d) {
                folders.push(d);
            }
        }
        files.push(file_entry(&complete, bytes));
    }
    let mut e: Vec<Entry> = folders.iter().map(|d| folder_entry(d)).collect();
    e.extend(files);
    e
}

fn archive(entries: &[Entry], gz: bool) -> Vec<u8> {
    if gz {
        let mut b = Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (h, d) in entries {
            ok(b.append(h, d.as_slice()));
        }
        let enc_short = ok(b.into_inner());
        ok(enc_short.finish())
    } else {
        let mut b = Builder::new(Vec::new());
        for (h, d) in entries {
            ok(b.append(h, d.as_slice()));
        }
        ok(b.into_inner())
    }
}

fn write_archive(path: &Path, entries: &[Entry], gz: bool) {
    if let Some(parent) = path.parent() {
        ok(fs::create_dir_all(parent));
    }
    ok(fs::write(path, archive(entries, gz)));
}

// =============================================================================================
// Order, versions, duplicates
// =============================================================================================

// exigence: NSO-PKG-STRUCTURE-01, NSO-PKG-STRUCTURE-02, NSO-PKG-STRUCTURE-06, BRIEF-PROD-7
#[tokio::test]
async fn load_three_independent_packages() {
    let bench = Bench::new("trois");
    for n in ["p1", "p2", "p3"] {
        TestPackage::new(n)
            .template("t1", &format!("content of {n}"))
            .write(&bench.packages());
    }
    let (loader, set) = load(&bench, &[bench.packages()]).await;
    assert_eq!(names(&set), ["p1", "p2", "p3"]);
    assert!(all_active(&set));
    for n in ["p1", "p2", "p3"] {
        let Some(p) = package(&set, n) else {
            panic!("package {n} missing");
        };
        let Some(content) = p.package.as_ref() else {
            panic!("package {n} has no content");
        };
        let module = format!("src/yang/m-{n}.yang");
        assert_eq!(content.yang_models().len(), 1);
        assert!(content.yang_models()[0].ends_with(Path::new(&module)));
        assert_eq!(template_names(p), ["t1"]);
        let text = ok(template_content(&content.templates()[0]));
        assert!(text.contains(&format!("content of {n}")));
    }
    let context = set.yang_context.clone();
    let Some(ctx) = context else {
        panic!("YANG context missing");
    };
    assert!(ctx.module_ref("tailf-ncs").is_some());
    for n in ["m-p1", "m-p2", "m-p3"] {
        assert!(ctx.module_ref(n).is_some(), "module {n} not compiled");
    }
    let q: Vec<_> = set
        .packages
        .iter()
        .filter_map(|p| p.package.clone())
        .collect();
    let keys = resolve_template_names(&q);
    assert!(keys.contains_key("p1:t1") && keys.contains_key("p3:t1"));
    assert_eq!(loader.state().len(), 3);
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn order_per_required_package() {
    let bench = Bench::new("ordre");
    TestPackage::new("a").requires("b").write(&bench.packages());
    TestPackage::new("b").requires("c").write(&bench.packages());
    TestPackage::new("c").write(&bench.packages());
    let (_c, first) = load(&bench, &[bench.packages()]).await;
    assert_eq!(names(&first), ["c", "b", "a"]);
    assert!(all_active(&first));
    let (_c2, second) = load(&bench, &[bench.packages()]).await;
    assert_eq!(names(&second), names(&first));
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn package_required_missing_isolates_package() {
    let bench = Bench::new("absent");
    TestPackage::new("a").requires("x").write(&bench.packages());
    TestPackage::new("b").write(&bench.packages());
    TestPackage::new("c").write(&bench.packages());
    let (_c, e) = load(&bench, &[bench.packages()]).await;
    assert_eq!(status(&e, "a"), Some(PackageStatus::Error));
    assert!(matches!(
        error_of(&e, "a"),
        Some(CompatError::MissingDependency { ref package, ref required })
            if package == "a" && required == "x"
    ));
    assert_eq!(status(&e, "b"), Some(PackageStatus::Active));
    assert_eq!(status(&e, "c"), Some(PackageStatus::Active));
    assert_eq!(names(&e).last().map(String::as_str), Some("a"));
}

// exigence: NSO-PKG-VERSION-02
#[tokio::test]
async fn required_incompatible_version() {
    let bench = Bench::new("versionreq");
    let d = bench.packages();
    TestPackage::new("a")
        .requires_bounds("b", Some("2.0"), None)
        .write(&d);
    TestPackage::new("b").version("1.5").write(&d);
    TestPackage::new("c")
        .requires_bounds("dd", None, Some("1.0"))
        .write(&d);
    TestPackage::new("dd").version("1.5").write(&d);
    // Numeric comparisons: 1.10 >= 1.9 and 1.9 <= 1.10 (never text).
    TestPackage::new("e")
        .requires_bounds("f", Some("1.9"), None)
        .write(&d);
    TestPackage::new("f").version("1.10").write(&d);
    TestPackage::new("g")
        .requires_bounds("h", None, Some("1.10"))
        .write(&d);
    TestPackage::new("h").version("1.9").write(&d);
    let (_c, e) = load(&bench, &[d]).await;
    let Some(CompatError::RequiredVersionIncompatible {
        package,
        required,
        found_entry,
        constraint,
    }) = error_of(&e, "a")
    else {
        panic!("a : VersionRequiseIncompatible expected");
    };
    assert_eq!(
        (package.as_str(), required.as_str(), found_entry.as_str()),
        ("a", "b", "1.5")
    );
    assert!(constraint.contains("2.0"), "bound missing : {constraint}");
    let Some(CompatError::RequiredVersionIncompatible {
        required,
        found_entry,
        constraint,
        ..
    }) = error_of(&e, "c")
    else {
        panic!("c : VersionRequiseIncompatible expected (max-version)");
    };
    assert_eq!((required.as_str(), found_entry.as_str()), ("dd", "1.5"));
    assert!(constraint.contains("1.0"), "bound missing : {constraint}");
    assert_eq!(status(&e, "e"), Some(PackageStatus::Active));
    assert_eq!(status(&e, "g"), Some(PackageStatus::Active));
    assert_eq!(status(&e, "b"), Some(PackageStatus::Active));
}

// exigence: NSO-PKG-META-07
#[tokio::test]
async fn cycle_dependencies() {
    let bench = Bench::new("cycle");
    let d = bench.packages();
    TestPackage::new("a").requires("b").write(&d);
    TestPackage::new("b").requires("a").write(&d);
    TestPackage::new("c").requires("c").write(&d);
    TestPackage::new("z").write(&d);
    let (_c, e) = load(&bench, &[d]).await;
    for n in ["a", "b"] {
        let Some(CompatError::DependencyCycle { packages }) = error_of(&e, n) else {
            panic!("{n} : CycleDependances expected");
        };
        assert!(packages.contains(&"a".to_owned()) && packages.contains(&"b".to_owned()));
        assert_eq!(status(&e, n), Some(PackageStatus::Error));
    }
    let Some(CompatError::DependencyCycle { packages }) = error_of(&e, "c") else {
        panic!("c : CycleDependances expected (self-dependency)");
    };
    assert!(packages.contains(&"c".to_owned()));
    assert_eq!(status(&e, "z"), Some(PackageStatus::Active));
}

// exigence: NSO-PKG-META-02, NSO-PKG-META-03
#[tokio::test]
async fn duplicate_package_name() {
    let bench = Bench::new("double");
    let d1 = bench.path("d1");
    let d2 = bench.path("d2");
    TestPackage::new("dup").version("1.0").write(&d1);
    TestPackage::new("autre").write(&d1);
    TestPackage::new("dup").version("2.0").write(&d2);
    let c = bench.loader();
    match c.do_load(&[d1.clone(), d2.clone()]).await {
        Ok(e) => {
            let doubled: Vec<&LoadedPackage> = e
                .packages
                .iter()
                .filter(|p| p.state.name == "dup")
                .collect();
            assert!(
                doubled
                    .iter()
                    .all(|p| p.state.status == PackageStatus::Error),
                "neither of the two must be active : {e:?}"
            );
            let errors: Vec<CompatError> = doubled
                .iter()
                .filter_map(|p| p.state.error.clone())
                .collect();
            assert!(!errors.is_empty());
            for err in errors {
                let CompatError::DuplicatedPackage { name, paths } = err else {
                    panic!("PaquetDuplique expected");
                };
                assert_eq!(name, "dup");
                assert_eq!(paths.len(), 2);
                assert!(paths.iter().any(|p| p.starts_with(&d1)));
                assert!(paths.iter().any(|p| p.starts_with(&d2)));
            }
            assert_eq!(status(&e, "autre"), Some(PackageStatus::Active));
        }
        Err(err) => {
            assert!(
                matches!(err, CompatError::DuplicatedPackage { .. }),
                "{err:?}"
            );
        }
    }
}

// exigence: NSO-PKG-VERSION-01
#[tokio::test]
async fn ncs_min_version_greater_than_emulated_version() {
    let bench = Bench::new("ncsver");
    let d = bench.packages();
    TestPackage::new("min67").min_ncs("6.7").write(&d);
    TestPackage::new("max60").max_ncs("6.0").write(&d);
    TestPackage::new("min61").min_ncs("6.1").write(&d);
    TestPackage::new("min6121").min_ncs("6.1.21").write(&d);
    // 6.1.9 is smaller than 6.1.21 (never compared as text).
    TestPackage::new("min619").min_ncs("6.1.9").write(&d);
    TestPackage::new("max6121").max_ncs("6.1.21").write(&d);
    let (_c, e) = load(&bench, &[d]).await;
    let Some(CompatError::VersionNcsIncompatible {
        package,
        min,
        emulated,
        ..
    }) = error_of(&e, "min67")
    else {
        panic!("min67 : VersionNcsIncompatible expected");
    };
    assert_eq!(package, "min67");
    assert_eq!(min, ["6.7"]);
    assert_eq!(emulated, "6.1.21");
    let Some(CompatError::VersionNcsIncompatible { max, .. }) = error_of(&e, "max60") else {
        panic!("max60 : VersionNcsIncompatible expected");
    };
    assert_eq!(max, ["6.0"]);
    for n in ["min61", "min6121", "min619", "max6121"] {
        assert_eq!(
            status(&e, n),
            Some(PackageStatus::Active),
            "{n} wrongly refused"
        );
    }
}

// exigence: BRIEF-PROD-8
#[tokio::test]
async fn default_emulated_version_6_1_21() {
    assert_eq!(ConfigLoader::default().emulated_ncs_version, "6.1.21");
    let bench = Bench::new("emulee");
    TestPackage::new("neuf")
        .min_ncs("6.7")
        .write(&bench.packages());
    let mut config = bench.config();
    config.emulated_ncs_version = "6.7".to_owned();
    let c = Loader::new(config);
    let e = ok(c.do_load(&[bench.packages()]).await);
    assert_eq!(e.emulated_ncs_version, "6.7");
    assert_eq!(status(&e, "neuf"), Some(PackageStatus::Active));
    let (_c, default_value) = load(&bench, &[bench.packages()]).await;
    assert_eq!(default_value.emulated_ncs_version, "6.1.21");
    assert_eq!(status(&default_value, "neuf"), Some(PackageStatus::Error));
}

// =============================================================================================
// Compiled files, YANG source
// =============================================================================================

// exigence: BRIEF-JUR-1
#[tokio::test]
async fn compiled_files_never_read() {
    let bench = Bench::new("compiles");
    let folder = TestPackage::new("livre")
        .template("t", "x")
        .file("load-dir/x.fxs", b"binaire")
        .file("private-jar/a.jar", b"binaire")
        .file("shared-jar/b.jar", b"binaire")
        .file("ncsc-out/c.ccl", b"binaire")
        .write(&bench.packages());
    for rel in [
        "load-dir/x.fxs",
        "private-jar/a.jar",
        "shared-jar/b.jar",
        "ncsc-out/c.ccl",
    ] {
        ok(fs::set_permissions(
            folder.join(rel),
            fs::Permissions::from_mode(0o0),
        ));
    }
    // Dangling links: any attempt to open would fail.
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        folder.join("load-dir/pendant.fxs"),
    ));
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        folder.join("ncsc-out/pendant.ccl"),
    ));
    let (_c, e) = load(&bench, &[bench.packages()]).await;
    assert_eq!(status(&e, "livre"), Some(PackageStatus::Active));
    assert!(error_of(&e, "livre").is_none());
    assert!(all_active(&e));
}

// exigence: BRIEF-JUR-1
#[tokio::test]
async fn package_delivered_compiled_without_yang_source() {
    let bench = Bench::new("sansyang");
    let folder = TestPackage::new("compile")
        .without_yang()
        .file("load-dir/x.fxs", b"binaire")
        .write(&bench.packages());
    ok(fs::set_permissions(
        folder.join("load-dir/x.fxs"),
        fs::Permissions::from_mode(0o0),
    ));
    ok(std::os::unix::fs::symlink(
        "/inexistant-nos-wp611t",
        folder.join("load-dir/pendant.fxs"),
    ));
    TestPackage::new("sain").write(&bench.packages());
    let (_c, e) = load(&bench, &[bench.packages()]).await;
    assert_eq!(status(&e, "compile"), Some(PackageStatus::Error));
    assert!(matches!(
        error_of(&e, "compile"),
        Some(CompatError::YangSourceAbsent { ref package }) if package == "compile"
    ));
    assert_eq!(status(&e, "sain"), Some(PackageStatus::Active));
}

#[tokio::test]
async fn yang_compile_error_is_scoped_to_its_package() {
    let bench = Bench::new("yang-invalide-tolerant");
    TestPackage::new("mauvais")
        .yang_extra("leaf invalid { type does-not-exist; }")
        .write(&bench.packages());
    TestPackage::new("sain").write(&bench.packages());

    let (loader, set) = load(&bench, &[bench.packages()]).await;

    assert_eq!(status(&set, "mauvais"), Some(PackageStatus::Error));
    assert!(error_of(&set, "mauvais").is_some());
    assert_eq!(status(&set, "sain"), Some(PackageStatus::Active));
    assert!(loader.state().iter().any(|package| {
        package.name == "mauvais"
            && package.status == PackageStatus::Error
            && package
                .error
                .as_ref()
                .is_some_and(|error| error.to_string().contains("YANG"))
    }));
    assert!(
        set.yang_context.is_some(),
        "the healthy package still has a YANG context"
    );
}

// =============================================================================================
// Components
// =============================================================================================

const NED_SPACE: &str = "urn:nos:test:ned-id/ned-demo";

// exigence: NSO-PKG-NEDID-01, BRIEF-PROD-3, NSO-PKG-COMPOSANT-02
#[tokio::test]
async fn ned_netconf_associated_with_profile() {
    let bench = Bench::new("nedprofil");
    TestPackage::new("ned-demo")
        .component(comp_ned_netconf("ned-demo", NED_SPACE, "ned-demo"))
        .write(&bench.packages());
    let c = bench.loader();
    c.associate_ned_id(NedIdentity::new(NED_SPACE, "ned-demo"), "profil-a");
    let e = ok(c.do_load(&[bench.packages()]).await);
    assert_eq!(status(&e, "ned-demo"), Some(PackageStatus::Active));
    let Some(p) = package(&e, "ned-demo") else {
        panic!("package missing");
    };
    assert_eq!(p.state.components.len(), 1);
    let comp = &p.state.components[0];
    assert_eq!(comp.status, ComponentStatus::Active);
    assert_eq!(comp.profile.as_deref(), Some("profil-a"));
    assert!(matches!(
        comp.kind,
        ComponentKind::Ned(ref d) if d.kind == NedKind::Netconf
    ));
    assert_eq!(
        comp.class_name,
        Some(NedIdentity::new(NED_SPACE, "ned-demo").to_string())
    );
    assert!(c.definitions_vm().is_empty(), "a NETCONF NED has no VM");
}

// exigence: NSO-DEVICE-NEDID-04, NSO-PKG-NEDID-01
#[tokio::test]
async fn ned_netconf_without_profile() {
    let bench = Bench::new("nedsansprofil");
    app_python("mixte", None)
        .component(comp_ned_netconf("ned-sans", NED_SPACE, "ned-sans"))
        .write(&bench.packages());
    TestPackage::new("service")
        .template("t", "x")
        .write(&bench.packages());
    let (c, e) = load(&bench, &[bench.packages()]).await;
    assert_eq!(status(&e, "service"), Some(PackageStatus::Active));
    assert_eq!(status(&e, "mixte"), Some(PackageStatus::Active));
    let Some(p) = package(&e, "mixte") else {
        panic!("mixed package missing");
    };
    let Some(ned) = p.state.components.iter().find(|c| c.name == "ned-sans") else {
        panic!("component ned-sans missing");
    };
    assert_eq!(ned.status, ComponentStatus::NedWithoutProfile);
    assert!(matches!(
        ned.error,
        Some(CompatError::NedWithoutProfile { ref package, ref ned_id })
            if package == "mixte" && ned_id.contains("ned-sans")
    ));
    let Some(app) = p.state.components.iter().find(|c| c.name == "app-mixte") else {
        panic!("component app-mixte missing");
    };
    assert_eq!(app.status, ComponentStatus::Active);
    assert_eq!(c.definitions_vm().len(), 1);
}

#[tokio::test]
async fn ned_schemas_are_isolated_by_identity_and_invalid_yang_is_package_error() {
    let bench = Bench::new("ned-schema-isole");
    TestPackage::new("ned-v1")
        .without_yang()
        .file(
            "src/yang/device.yang",
            b"module device { yang-version 1.1; namespace 'urn:test:device:v1'; prefix d; container version-one; }",
        )
        .component(comp_ned_netconf("driver", "http://tail-f.com/ns/ned-id/x-nc-1.0", "x-nc-1.0"))
        .write(&bench.packages());
    TestPackage::new("ned-v2")
        .without_yang()
        .file(
            "src/yang/device.yang",
            b"module device { yang-version 1.1; namespace 'urn:test:device:v2'; prefix d; container version-two; }",
        )
        .component(comp_ned_netconf("driver", "http://tail-f.com/ns/ned-id/x-nc-2.0", "x-nc-2.0"))
        .write(&bench.packages());
    TestPackage::new("ned-invalid")
        .without_yang()
        .file("src/yang/device.yang", b"module device { broken")
        .component(comp_ned_netconf(
            "driver",
            "http://tail-f.com/ns/ned-id/x-invalid",
            "x-invalid",
        ))
        .write(&bench.packages());

    let (_, set) = load(&bench, &[bench.packages()]).await;
    let schema_v1 =
        &set.ned_schemas[&NedIdentity::new("http://tail-f.com/ns/ned-id/x-nc-1.0", "x-nc-1.0")];
    let schema_v2 =
        &set.ned_schemas[&NedIdentity::new("http://tail-f.com/ns/ned-id/x-nc-2.0", "x-nc-2.0")];
    assert_eq!(
        schema_v1.module("device").expect("v1 module").namespace,
        "urn:test:device:v1"
    );
    assert_eq!(
        schema_v2.module("device").expect("v2 module").namespace,
        "urn:test:device:v2"
    );
    assert_eq!(status(&set, "ned-invalid"), Some(PackageStatus::Error));
    assert!(
        package(&set, "ned-invalid")
            .and_then(|p| p.state.error.as_ref())
            .is_some()
    );
}

// exigence: NSO-PKG-COMPOSANT-04, NSO-DEVICE-SCHEMAS-04
#[tokio::test]
async fn ned_pilot_package_uses_metadata_name_and_ignores_compiled_yang_outputs() {
    let bench = Bench::new("nso-pilot-large-yang");
    let identity = NedIdentity::new("http://tail-f.com/ns/ned-id/ned_t-nc-1.0", "ned_t-nc-1-0");
    let mut yang = String::from(
        "module x-router { yang-version 1.1; namespace \"urn:test:x-router\"; prefix xr;\n",
    );
    for index in 0..97 {
        yang.push_str(&format!(
            "import aux-{index:03} {{ prefix a{index:03}; }}\n"
        ));
    }
    yang.push_str("container router { leaf hostname { type string; } list port { key name; leaf name { type string; }\n");
    let payload = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(16);
    let mut leaf_index = 0;
    while yang.len() < 30 * 1024 * 1024 {
        yang.push_str(&format!(
            "leaf payload{leaf_index:06} {{ type string; description \"{leaf_index} {payload}\"; }}\n"
        ));
        leaf_index += 1;
    }
    assert!(yang.len() < 30 * 1024 * 1024 + 2_048);
    assert!(
        leaf_index > 10_000,
        "the large module contains many generated leaves"
    );
    yang.push_str("} } }\n");

    let package_name = "ned_t-nc-1.0";
    let package_dir = bench.packages().join("ned_t");
    TestPackage::new("ned_t")
        .without_yang()
        .component(comp_ned_netconf(
            "driver",
            &identity.namespace,
            &identity.name,
        ))
        .file("src/yang/x-router.yang", yang.as_bytes())
        .write(&bench.packages());
    let meta_file = package_dir.join("package-meta-data.xml");
    let metadata = fs::read_to_string(&meta_file).unwrap_or_else(|error| panic!("{error}"));
    fs::write(
        &meta_file,
        metadata.replace(
            "<name>ned_t</name>",
            &format!("<name>{package_name}</name>"),
        ),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    for index in 0..97 {
        fs::write(
            package_dir.join(format!("src/yang/aux-{index:03}.yang")),
            format!("module aux-{index:03} {{ namespace \"urn:test:aux:{index}\"; prefix a; typedef t {{ type string; }} }}"),
        )
        .unwrap_or_else(|error| panic!("{error}"));
    }
    fs::write(
        package_dir.join("src/yang/augment.yang"),
        "module router-augment { yang-version 1.1; namespace \"urn:test:router-augment\"; prefix ra; import x-router { prefix xr; } augment /xr:router { leaf augmented { type string; } } }",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    fs::write(
        package_dir.join("src/yang/deviation.yang"),
        "module router-deviation { yang-version 1.1; namespace \"urn:test:router-deviation\"; prefix rd; import x-router { prefix xr; } deviation /xr:router/xr:hostname { deviate add { must \"string-length(.) > 0\"; } } }",
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let compiled_yang = package_dir.join("src/ncsc-out/modules/yang");
    fs::create_dir_all(&compiled_yang).unwrap_or_else(|error| panic!("{error}"));
    fs::write(
        compiled_yang.join("invalid.yang"),
        "not valid YANG".repeat(2_000_000),
    )
    .unwrap_or_else(|error| panic!("{error}"));
    let load_dir = package_dir.join("load-dir");
    fs::create_dir_all(&load_dir).unwrap_or_else(|error| panic!("{error}"));
    fs::write(load_dir.join("ignored.fxs"), b"not a compiled model")
        .unwrap_or_else(|error| panic!("{error}"));

    TestPackage::new("ned-bad")
        .without_yang()
        .file("src/yang/bad.yang", b"module bad { broken")
        .component(comp_ned_netconf(
            "driver",
            "http://tail-f.com/ns/ned-id/bad",
            "bad",
        ))
        .write(&bench.packages());
    let loader = bench.loader();
    loader.associate_ned_id(identity.clone(), "profil-pilote");
    let load_started = std::time::Instant::now();
    let set = ok(loader.do_load(&[bench.packages()]).await);
    eprintln!(
        "large NED package load (30 MiB YANG, 100 modules): {:?}",
        load_started.elapsed()
    );
    assert_eq!(status(&set, package_name), Some(PackageStatus::Active));
    assert_eq!(status(&set, "ned-bad"), Some(PackageStatus::Error));
    assert!(set.ned_schemas.contains_key(&identity));
    assert!(
        set.ned_schemas[&identity]
            .module("router-augment")
            .is_some()
    );
    assert!(
        set.ned_schemas[&identity]
            .module("router-deviation")
            .is_some()
    );
    assert!(set.ned_schemas[&identity].module("aux-096").is_some());
    assert!(
        loader
            .state()
            .iter()
            .any(|state| state.name == package_name)
    );
}

// exigence: NSO-PKG-COMPOSANT-02, NSO-PKG-COMPOSANT-03
#[tokio::test]
async fn component_java_or_ned_cli_refused() {
    let bench = Bench::new("java");
    app_python("melange", None)
        .component(comp_application_java("app-java"))
        .component(comp_callback_java("rappel-java"))
        .component(comp_ned_other("ned-cli", "cli", NED_SPACE, "ned-cli"))
        .component(comp_ned_other(
            "ned-generique",
            "generic",
            NED_SPACE,
            "ned-generique",
        ))
        .component(comp_ned_other("ned-snmp", "snmp", NED_SPACE, "ned-snmp"))
        .write(&bench.packages());
    let (c, e) = load(&bench, &[bench.packages()]).await;
    // Contract choice: the rest of the package is loaded, the refused component is `NotSupported`.
    assert_eq!(status(&e, "melange"), Some(PackageStatus::Active));
    let Some(p) = package(&e, "melange") else {
        panic!("package missing");
    };
    for (name, word) in [
        ("app-java", "java"),
        ("rappel-java", "java"),
        ("ned-cli", "cli"),
        ("ned-generique", "generique"),
        ("ned-snmp", "snmp"),
    ] {
        let Some(comp) = p.state.components.iter().find(|c| c.name == name) else {
            panic!("component {name} missing");
        };
        assert_eq!(comp.status, ComponentStatus::NotSupported, "{name}");
        let Some(CompatError::UnsupportedComponent {
            package,
            component,
            kind,
        }) = comp.error.clone()
        else {
            panic!("{name} : ComposantNonSupporte expected");
        };
        assert_eq!((package.as_str(), component.as_str()), ("melange", name));
        assert!(kind.contains(word), "kind « {kind} » does not name {word}");
    }
    let Some(app) = p.state.components.iter().find(|c| c.name == "app-melange") else {
        panic!("Python component missing");
    };
    assert_eq!(app.status, ComponentStatus::Active);
    assert_eq!(c.definitions_vm().len(), 1);
}

// =============================================================================================
// Machines virtuelles Python
// =============================================================================================

// exigence: NSO-PYAPI-VM-01, NSO-PYAPI-VM-02, NSO-PYAPI-VM-03, NSO-PKG-STRUCTURE-07
#[tokio::test]
async fn vm_grouped_by_vm_name_and_pythonpath() {
    let bench = Bench::new("vm");
    let d = bench.packages();
    let package_ref = TestPackage::new("d").python("# library\n");
    package_ref.write(&d);
    let a = app_python("a", Some("vm-ab")).requires("d");
    a.write(&d);
    let b = app_python("b", Some("vm-ab"));
    b.write(&d);
    let c = app_python("c", None);
    c.write(&d);
    let (loader, e) = load(&bench, std::slice::from_ref(&d)).await;
    assert!(all_active(&e));
    let vms = loader.definitions_vm();
    assert_eq!(
        vms.iter().map(|v| v.name.as_str()).collect::<Vec<_>>(),
        ["c", "vm-ab"]
    );
    let vm_c = &vms[0];
    assert_eq!(vm_c.packages, ["c"]);
    assert_eq!(
        vm_c.python_path
            .iter()
            .map(|p| canonical(p))
            .collect::<Vec<_>>(),
        [canonical(&c.folder_python(&d))]
    );
    let vm_ab = &vms[1];
    let mut members = vm_ab.packages.clone();
    members.sort();
    assert_eq!(members, ["a", "b"]);
    assert_eq!(
        vm_ab
            .python_path
            .iter()
            .map(|p| canonical(p))
            .collect::<Vec<_>>(),
        [
            canonical(&a.folder_python(&d)),
            canonical(&b.folder_python(&d)),
            canonical(&package_ref.folder_python(&d))
        ]
    );
    assert_eq!(vm_ab.callback_model, CallbackModel::Threading);
    assert!(vm_ab.components.contains(&PythonComponent {
        package: "a".to_owned(),
        component: "app-a".to_owned(),
        class_name: "a.main.App".to_owned(),
        startup_phase: None,
    }));
    assert!(vm_ab.components.iter().any(|c| c.package == "b"));
    assert_eq!(
        package(&e, "a").and_then(|p| p.state.vm.clone()).as_deref(),
        Some("vm-ab")
    );
    assert_eq!(
        package(&e, "c").and_then(|p| p.state.vm.clone()).as_deref(),
        Some("c")
    );
    assert_eq!(package(&e, "d").and_then(|p| p.state.vm.clone()), None);
}

// exigence: NSO-PYAPI-VM-05, NSO-PKG-META-04
#[tokio::test]
async fn callpoint_multiprocessing_gives_a_vm_threading() {
    let bench = Bench::new("multiproc");
    app_python("mp", Some("vm-mp"))
        .callpoint("multiprocessing")
        .write(&bench.packages());
    app_python("th", Some("vm-th"))
        .callpoint("threading")
        .write(&bench.packages());
    let (c, e) = load(&bench, &[bench.packages()]).await;
    let vms = c.definitions_vm();
    let Some(vm) = vms.iter().find(|v| v.name == "vm-mp") else {
        panic!("VM vm-mp missing : {vms:?}");
    };
    assert_eq!(vm.callback_model, CallbackModel::Threading);
    assert_eq!(status(&e, "mp"), Some(PackageStatus::Active));
    assert!(
        !c.state()
            .iter()
            .find(|p| p.name == "mp")
            .map(|p| p.warnings.clone())
            .unwrap_or_default()
            .is_empty(),
        "a warning is expected for multiprocessing"
    );
    assert!(
        package(&e, "th")
            .map(|p| p.state.warnings.is_empty())
            .unwrap_or(false),
        "threading gives no warning"
    );
}

// exigence: NSO-PYAPI-VM-01
#[tokio::test]
async fn package_without_python_no_vm() {
    let bench = Bench::new("sanspython");
    TestPackage::new("gabarit")
        .template("t", "x")
        .write(&bench.packages());
    // Python component declared but no `python/` folder: no VM either.
    TestPackage::new("sans-dossier")
        .component(comp_python("app", "sans_dossier.main.App"))
        .write(&bench.packages());
    let (c, e) = load(&bench, &[bench.packages()]).await;
    assert_eq!(status(&e, "gabarit"), Some(PackageStatus::Active));
    assert!(c.definitions_vm().is_empty());
    assert_eq!(
        package(&e, "gabarit").and_then(|p| p.state.vm.clone()),
        None
    );
}

// =============================================================================================
// Supported NED and template mode
// =============================================================================================

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04, NSO-TEMPLATE-NAMESPACE-05, NSO-TEMPLATE-NAMESPACE-06, NSO-TEMPLATE-NAMESPACE-07
#[tokio::test]
async fn supported_ned_id_filters_and_relaxed_mode() {
    let bench = Bench::new("supported");
    let d = bench.packages();
    let loaded_space = "urn:nos:test:ned-id/ned-charge";
    let absent_space = "urn:nos:test:ned-id/ned-absent";
    TestPackage::new("paquet-ned")
        .component(comp_ned_netconf("ned-charge", loaded_space, "ned-charge"))
        .write(&d);
    TestPackage::new("sup-absent")
        .template("t", "x")
        .supported(absent_space, "ned-absent")
        .write(&d);
    TestPackage::new("sup-charge")
        .template("t", "x")
        .supported(loaded_space, "ned-charge")
        .write(&d);
    TestPackage::new("sup-match")
        .template("t", "x")
        .expression(".*:ned-charge")
        .expression(".*:ned-inconnu")
        .write(&d);
    let c = bench.loader();
    c.associate_ned_id(NedIdentity::new(loaded_space, "ned-charge"), "profil-c");
    let e = ok(c.do_load(&[d]).await);
    assert!(all_active(&e));
    let mode = |n: &str| {
        package(&e, n)
            .and_then(|p| p.meta.as_ref())
            .map(|m| m.mode_templates)
    };
    assert_eq!(mode("sup-absent"), Some(TemplateLoadingMode::Releases));
    assert_eq!(mode("sup-charge"), Some(TemplateLoadingMode::Strict));
    assert_eq!(mode("sup-match"), Some(TemplateLoadingMode::Strict));
    let Some(meta) = package(&e, "sup-match").and_then(|p| p.meta.as_ref()) else {
        panic!("sup-match metadata missing");
    };
    assert!(meta.supported_ned_id(&NedIdentity::new(loaded_space, "ned-charge")));
    assert!(!meta.supported_ned_id(&NedIdentity::new(loaded_space, "autre")));
}

// =============================================================================================
// Read-only directory
// =============================================================================================

// exigence: BRIEF-PROD-7
#[tokio::test]
async fn directory_read_only() {
    let bench = Bench::new("lectureseule");
    app_python("p1", Some("vm1"))
        .template("t", "x")
        .write(&bench.packages());
    TestPackage::new("p2")
        .requires("p1")
        .template("t", "y")
        .write(&bench.packages());
    read_only(&bench.packages());
    let prior = snapshot(&bench.packages());
    assert!(!prior.is_empty());
    let (c, e) = load(&bench, &[bench.packages()]).await;
    assert!(all_active(&e));
    assert_eq!(names(&e), ["p1", "p2"]);
    assert_eq!(c.definitions_vm().len(), 1);
    assert_eq!(snapshot(&bench.packages()), prior);
}

// =============================================================================================
// Reloading
// =============================================================================================

// exigence: NSO-PKG-CHARGEMENT-03, NSO-PKG-CHARGEMENT-04
#[tokio::test]
async fn reload_add() {
    let bench = Bench::new("rajout");
    let d = bench.packages();
    app_python("p1", Some("vm1")).write(&d);
    TestPackage::new("p2").template("t", "x").write(&d);
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    TestPackage::new("p3").template("t", "z").write(&d);
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(report.published);
    assert_eq!(report.added_items, ["p3"]);
    assert!(report.removed_entries.is_empty());
    assert!(report.modifies.is_empty());
    assert_eq!(report.unchanged_list, ["p1", "p2"]);
    assert!(report.in_error.is_empty());
    assert_eq!(
        report
            .results
            .iter()
            .map(|r| (r.name.as_str(), r.ok))
            .collect::<Vec<_>>(),
        [("p1", true), ("p2", true), ("p3", true)]
    );
    assert!(report.vm_to_relaunch.is_empty());
    assert!(report.vm_to_launch.is_empty());
    assert!(report.vm_to_stop.is_empty());
    let Some(new) = c.set() else {
        panic!("no set");
    };
    assert_eq!(names(&new), ["p1", "p2", "p3"]);
    assert_eq!(names(&old), ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn reload_modified_template() {
    let bench = Bench::new("rtemplate");
    let d = bench.packages();
    TestPackage::new("p1")
        .template("t", "version one")
        .write(&d);
    TestPackage::new("p2").template("t", "stable").write(&d);
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    TestPackage::new("p1")
        .template("t", "version two")
        .write(&d);
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(report.published);
    assert_eq!(report.modifies, ["p1"]);
    assert_eq!(report.unchanged_list, ["p2"]);
    assert!(report.added_items.is_empty() && report.removed_entries.is_empty());
    let Some(new) = c.set() else {
        panic!("no set");
    };
    // A snapshot already taken is not modified in place: it is another set.
    assert!(!Arc::ptr_eq(&old, &new));
    assert_eq!(names(&old), names(&new));
    let Some(tpl) = package(&new, "p1")
        .and_then(|p| p.package.as_ref())
        .and_then(|q| q.templates().first().cloned())
    else {
        panic!("template for p1 missing");
    };
    assert!(ok(template_content(&tpl)).contains("version two"));
    // Nothing has changed since: no modification.
    let still = ok(c.reload(&ReloadOptions::default()).await);
    assert!(
        still.modifies.is_empty()
            && still.added_items.is_empty()
            && still.removed_entries.is_empty()
    );
    assert_eq!(still.unchanged_list, ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn reload_invalid_package_all_or_nothing() {
    let bench = Bench::new("rinvalide");
    let d = bench.packages();
    TestPackage::new("p1").template("t", "x").write(&d);
    TestPackage::new("p2").write(&d);
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    ok(fs::write(
        d.join("p1/package-meta-data.xml"),
        "<ncs-package><pas-ferme",
    ));
    TestPackage::new("p3").write(&d);
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(!report.published);
    let Some(r1) = report.results.iter().find(|r| r.name == "p1") else {
        panic!("result for p1 missing : {report:?}");
    };
    assert!(!r1.ok);
    assert!(r1.error.is_some());
    assert!(report.in_error.iter().any(|(n, _)| n == "p1"));
    let Some(current) = c.set() else {
        panic!("no set");
    };
    assert!(Arc::ptr_eq(&old, &current), "the old set must remain");
    assert_eq!(names(&current), ["p1", "p2"]);
    assert!(all_active(&current));
    let state = c.state();
    assert_eq!(
        state.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        ["p1", "p2"]
    );
    assert!(state.iter().all(|p| p.status == PackageStatus::Active));
}

// exigence: NSO-PKG-CHARGEMENT-03
#[tokio::test]
async fn reload_directory_disappeared_keeps_old_set() {
    let bench = Bench::new("rdisparu");
    let never = bench.loader();
    let r = never.reload(&ReloadOptions::default()).await;
    assert!(
        matches!(r, Err(CompatError::MissingPackage { .. })),
        "{r:?}"
    );
    let d = bench.packages();
    TestPackage::new("p1").write(&d);
    TestPackage::new("p2").write(&d);
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    ok(fs::remove_dir_all(&d));
    let r = c.reload(&ReloadOptions::default()).await;
    assert!(
        matches!(r, Err(CompatError::MissingPackage { .. })),
        "{r:?}"
    );
    let Some(current) = c.set() else {
        panic!("the old set disappeared");
    };
    assert!(Arc::ptr_eq(&old, &current));
    assert_eq!(c.state().len(), 2);
    assert!(c.state().iter().all(|p| p.status == PackageStatus::Active));
    // The directory comes back: the next reload succeeds.
    TestPackage::new("p1").write(&d);
    TestPackage::new("p2").write(&d);
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(report.published);
    assert_eq!(report.unchanged_list, ["p1", "p2"]);
}

// exigence: NSO-PKG-CHARGEMENT-06
#[tokio::test]
async fn reload_removal_with_instances_refused() {
    let bench = Bench::new("rretrait");
    let d = bench.packages();
    for n in ["p1", "p2", "p3"] {
        TestPackage::new(n).template("t", "x").write(&d);
    }
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    ok(fs::remove_dir_all(d.join("p2")));
    let mut options = ReloadOptions::default();
    options
        .instances_by_package
        .insert("p2".to_owned(), vec_text(&["s2", "s1"]));
    let r = c.reload(&options).await;
    let Err(CompatError::ReloadRefused {
        reason:
            ReloadReason::RemovalWithInstances {
                package,
                total,
                instances,
            },
    }) = r
    else {
        panic!("RetraitAvecInstances expected, got {r:?}");
    };
    assert_eq!(package, "p2");
    assert_eq!(total, 2);
    assert_eq!(instances, ["s1", "s2"]);
    let Some(current) = c.set() else {
        panic!("no set");
    };
    assert!(Arc::ptr_eq(&old, &current));
    // The list is capped at 10; `total` gives the real count.
    let many: Vec<String> = (1..=15).map(|i| format!("i{i:02}")).collect();
    options.instances_by_package.insert("p2".to_owned(), many);
    let r = c.reload(&options).await;
    let Err(CompatError::ReloadRefused {
        reason: ReloadReason::RemovalWithInstances {
            total, instances, ..
        },
    }) = r
    else {
        panic!("RetraitAvecInstances expected, got {r:?}");
    };
    assert_eq!(total, 15);
    assert_eq!(instances.len(), 10);
    assert_eq!(instances[0], "i01");
    // With `force`: accepted, with a warning.
    options.force = true;
    let report = ok(c.reload(&options).await);
    assert!(report.published);
    assert_eq!(report.removed_entries, ["p2"]);
    assert!(!report.warnings.is_empty());
    let Some(new) = c.set() else {
        panic!("no set");
    };
    assert_eq!(names(&new), ["p1", "p3"]);
}

// exigence: NSO-PKG-CHARGEMENT-05
// exigence-na: NSO-PKG-CHARGEMENT-08 no CDB update in J6, a YANG change is refused
// exigence-na: NSO-PKG-CHARGEMENT-09 no waiting for transactions in J6, an added module does not force a wait
#[tokio::test]
async fn reload_modified_yang_refused_in_j6() {
    let bench = Bench::new("ryang");
    let d = bench.packages();
    TestPackage::new("p1").write(&d);
    TestPackage::new("p2").write(&d);
    let (c, old) = load(&bench, std::slice::from_ref(&d)).await;
    TestPackage::new("p1")
        .yang_extra("leaf y { type string; }")
        .write(&d);
    for force in [false, true] {
        let options = ReloadOptions {
            force,
            ..ReloadOptions::default()
        };
        let r = c.reload(&options).await;
        let Err(CompatError::ReloadRefused {
            reason: ReloadReason::ModifiedSchema { package, module },
        }) = r
        else {
            panic!("SchemaModifie expected (force = {force}), got {r:?}");
        };
        assert_eq!((package.as_str(), module.as_str()), ("p1", "m-p1"));
        let Some(current) = c.set() else {
            panic!("no set");
        };
        assert!(Arc::ptr_eq(&old, &current));
    }
    // The YANG returns to its original text: nothing left to refuse.
    TestPackage::new("p1").write(&d);
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(report.published);
    assert!(report.modifies.is_empty());
}

// exigence: NSO-PKG-CHARGEMENT-04, NSO-PYAPI-VM-03
#[tokio::test]
async fn reload_report_per_package_and_vm_to_relaunch() {
    let bench = Bench::new("rvm");
    let d = bench.packages();
    app_python("a", Some("vm-ab")).write(&d);
    app_python("b", Some("vm-ab")).write(&d);
    app_python("c", Some("vm-c")).write(&d);
    app_python("dd", Some("vm-dd")).write(&d);
    let (c, _old) = load(&bench, std::slice::from_ref(&d)).await;
    // Python code modified in a; Python package added (new VM); dd removed.
    ok(fs::write(d.join("a/python/a/__init__.py"), "# v2\n"));
    app_python("e", Some("vm-e")).write(&d);
    ok(fs::remove_dir_all(d.join("dd")));
    let report = ok(c.reload(&ReloadOptions::default()).await);
    assert!(report.published);
    assert_eq!(report.modifies, ["a"]);
    assert_eq!(report.added_items, ["e"]);
    assert_eq!(report.removed_entries, ["dd"]);
    assert_eq!(report.unchanged_list, ["b", "c"]);
    assert_eq!(report.vm_to_relaunch, ["vm-ab"]);
    assert_eq!(report.vm_to_launch, ["vm-e"]);
    assert_eq!(report.vm_to_stop, ["vm-dd"]);
    assert!(
        report.results.iter().all(|r| r.ok),
        "each known package has its true/false value : {:?}",
        report.results
    );
    // Adding a package to an existing VM, then removing a package from a VM that keeps running.
    app_python("f", Some("vm-c")).write(&d);
    let r2 = ok(c.reload(&ReloadOptions::default()).await);
    assert_eq!(r2.added_items, ["f"]);
    assert_eq!(r2.vm_to_relaunch, ["vm-c"]);
    assert!(r2.vm_to_launch.is_empty() && r2.vm_to_stop.is_empty());
    ok(fs::remove_dir_all(d.join("b")));
    let r3 = ok(c.reload(&ReloadOptions::default()).await);
    assert_eq!(r3.removed_entries, ["b"]);
    assert_eq!(r3.vm_to_relaunch, ["vm-ab"]);
    assert!(r3.vm_to_stop.is_empty());
}

// =============================================================================================
// Package state
// =============================================================================================

// exigence: NSO-PKG-META-08, NSO-PYAPI-VM-08, NSO-DEVICE-NEDID-02
#[tokio::test]
async fn state_of_packages() {
    let bench = Bench::new("etatpaquets");
    let d = bench.packages();
    app_python("actif", None)
        .version("2.3")
        .component(comp_ned_netconf("ned-x", NED_SPACE, "ned-x"))
        .write(&d);
    app_python("avert", Some("vm-avert"))
        .callpoint("multiprocessing")
        .write(&d);
    ok(fs::create_dir_all(d.join("casse")));
    ok(fs::write(
        d.join("casse/package-meta-data.xml"),
        "<ncs-package><pas-ferme",
    ));
    let c = bench.loader();
    c.associate_ned_id(NedIdentity::new(NED_SPACE, "ned-x"), "profil-x");
    ok(c.do_load(std::slice::from_ref(&d)).await);
    let state: Vec<PackageState> = c.state();
    assert_eq!(
        state.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        ["actif", "avert", "casse"]
    );
    let active = &state[0];
    assert_eq!(active.version, "2.3");
    assert_eq!(active.status, PackageStatus::Active);
    assert!(active.error.is_none() && active.warnings.is_empty());
    assert!(active.origin.starts_with(&d));
    assert_eq!(active.vm.as_deref(), Some("actif"));
    assert_eq!(active.components.len(), 2);
    let app = &active.components[0];
    assert_eq!(app.name, "app-actif");
    assert_eq!(app.kind.label(), "application-python");
    assert_eq!(app.class_name.as_deref(), Some("actif.main.App"));
    assert_eq!(app.status, ComponentStatus::Active);
    let ned = &active.components[1];
    assert_eq!(ned.kind.label(), "ned-netconf");
    assert_eq!(ned.profile.as_deref(), Some("profil-x"));
    assert_eq!(ned.status, ComponentStatus::Active);
    let warn = &state[1];
    assert_eq!(warn.status, PackageStatus::Active);
    assert!(!warn.warnings.is_empty());
    assert_eq!(warn.vm.as_deref(), Some("vm-avert"));
    let letter_case = &state[2];
    assert_eq!(letter_case.status, PackageStatus::Error);
    assert!(letter_case.error.is_some());
    assert_eq!(letter_case.version, "");
    assert!(letter_case.components.is_empty());
    assert_eq!(letter_case.vm, None);
}

// =============================================================================================
// Archives
// =============================================================================================

fn package_archive() -> TestPackage {
    TestPackage::new("mon-paquet")
        .template("t", "modele")
        .component(comp_python("app", "mon_paquet.main.App"))
        .python("# code\n")
}

// exigence: NSO-PKG-STRUCTURE-03, BRIEF-TECH-14
#[tokio::test]
async fn archive_tar_gz_loaded() {
    let bench = Bench::new("targz");
    let p = package_archive();
    let path = bench.path("archives/mon-paquet-1.0.tar.gz");
    write_archive(&path, &package_entries(&p), true);
    let (_c, e) = load(&bench, std::slice::from_ref(&path)).await;
    assert_eq!(names(&e), ["mon-paquet"]);
    assert!(all_active(&e));
    // Same result as the equivalent folder.
    let banc2 = Bench::new("targz-dossier");
    p.write(&banc2.packages());
    let (_c2, e2) = load(&banc2, &[banc2.packages()]).await;
    assert_eq!(summary(&e), summary(&e2));
    // Extracted under the state directory, never next to the archive.
    let Some(folder) = package(&e, "mon-paquet")
        .and_then(|p| p.package.as_ref())
        .map(|q| canonical(q.folder()))
    else {
        panic!("package without folder");
    };
    assert!(folder.starts_with(canonical(&bench.state())), "{folder:?}");
    assert!(!folder.starts_with(canonical(&bench.path("archives"))));
}

// exigence: NSO-PKG-STRUCTURE-03
#[tokio::test]
async fn archive_tar_and_tgz() {
    let bench = Bench::new("tartgz");
    let a = TestPackage::new("aa").template("t", "a");
    let b = TestPackage::new("bb").template("t", "b");
    let tar = bench.path("archives/aa-1.0.tar");
    let tgz = bench.path("archives/bb-1.0.tgz");
    write_archive(&tar, &package_entries(&a), false);
    write_archive(&tgz, &package_entries(&b), true);
    let (_c, e) = load(&bench, &[tar, tgz]).await;
    assert_eq!(names(&e), ["aa", "bb"]);
    assert!(all_active(&e));
    let banc2 = Bench::new("tartgz-dossier");
    a.write(&banc2.packages());
    b.write(&banc2.packages());
    let (_c2, e2) = load(&banc2, &[banc2.packages()]).await;
    assert_eq!(summary(&e), summary(&e2));
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-VERSION-04
#[tokio::test]
async fn archive_name_prefix_version_ncs() {
    let p = package_archive();
    let mut summaries = Vec::new();
    for file in ["ncs-1.0-mon-paquet-1.0.tar.gz", "mon-paquet-1.0.tar.gz"] {
        let bench = Bench::new("nomarchive");
        let path = bench.path(&format!("archives/{file}"));
        write_archive(&path, &package_entries(&p), true);
        let (c, e) = load(&bench, &[path]).await;
        assert_eq!(names(&e), ["mon-paquet"], "{file}");
        assert!(all_active(&e));
        assert_eq!(e.packages[0].state.version, "1.0");
        assert!(
            c.state()[0].warnings.is_empty(),
            "archive name consistent: no warning"
        );
        summaries.push(summary(&e));
    }
    assert_eq!(summaries[0], summaries[1]);
    // Inconsistent file name: the name comes from the metadata, with a warning.
    let bench = Bench::new("nomincoherent");
    let path = bench.path("archives/autre-nom-2.0.tar.gz");
    write_archive(&path, &package_entries(&p), true);
    let (c, e) = load(&bench, &[path]).await;
    assert_eq!(names(&e), ["mon-paquet"]);
    assert_eq!(status(&e, "mon-paquet"), Some(PackageStatus::Active));
    assert!(!c.state()[0].warnings.is_empty());
}

// exigence: NSO-PKG-STRUCTURE-03
#[tokio::test]
async fn archive_extracted_in_state_directory() {
    // Archive in a read-only directory: nothing is written next to it.
    let bench = Bench::new("extraction");
    let path = bench.path("ro/mon-paquet-1.0.tar.gz");
    write_archive(&path, &package_entries(&package_archive()), true);
    read_only(&bench.path("ro"));
    let prior = snapshot(&bench.path("ro"));
    let (_c, e) = load(&bench, std::slice::from_ref(&path)).await;
    assert!(all_active(&e));
    assert_eq!(snapshot(&bench.path("ro")), prior);
    assert!(
        !all_names(&bench.state()).is_empty(),
        "the extraction is under the state directory"
    );
    // Second extraction of the same archive: it replaces the first.
    let banc2 = Bench::new("reextraction");
    let chemin2 = banc2.path("archives/mon-paquet-1.0.tar.gz");
    let v1 = package_archive().template("ancien", "a");
    write_archive(&chemin2, &package_entries(&v1), true);
    let c = banc2.loader();
    ok(c.do_load(std::slice::from_ref(&chemin2)).await);
    assert!(all_names(&banc2.state()).contains(&"ancien.xml".to_owned()));
    let v2 = package_archive().template("nouveau", "b");
    write_archive(&chemin2, &package_entries(&v2), true);
    let e2 = ok(c.do_load(&[chemin2]).await);
    let Some(p) = package(&e2, "mon-paquet") else {
        panic!("package missing");
    };
    let mut templates = template_names(p);
    templates.sort();
    assert_eq!(templates, ["nouveau", "t"]);
    let state_names = all_names(&banc2.state());
    assert!(
        !state_names.contains(&"ancien.xml".to_owned()),
        "{state_names:?}"
    );
    assert!(
        !state_names.iter().any(|n| n.contains(".tmp-")),
        "no temporary folder remains : {state_names:?}"
    );
}

/// Entries of a valid package, to which the test adds a dangerous entry.
fn valid_base() -> Vec<Entry> {
    package_entries(&TestPackage::new("mon-paquet"))
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn archive_paths_dangerous_refused() {
    let mut bench = Bench::new("hostile");
    let target = bench.path("cible");
    ok(fs::create_dir_all(&target));
    let absolute = std::env::temp_dir().join(format!(
        "nos-wp611t-abs-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    bench.external_items.push(absolute.clone());
    let absolute_path = format!("{}/evil-abs", absolute.display());
    let text_target = target.display().to_string();
    let mut case: Vec<(&str, Vec<Entry>)> = Vec::new();
    let mut added = |name: &'static str, extra: Vec<Entry>| {
        let mut e = valid_base();
        e.extend(extra);
        case.push((name, e));
    };
    added("parent", vec![file_entry("../evil-parent", b"x".to_vec())]);
    added(
        "parent-profond",
        vec![file_entry("mon-paquet/../../evil-profond", b"x".to_vec())],
    );
    added("absolu", vec![file_entry(&absolute_path, b"x".to_vec())]);
    added(
        "lien-etc",
        vec![(
            in_header(
                "mon-paquet/lien",
                EntryType::Symlink,
                0o777,
                0,
                Some("/etc"),
            ),
            Vec::new(),
        )],
    );
    added(
        "lien-puis-fichier",
        vec![
            (
                in_header(
                    "mon-paquet/lien",
                    EntryType::Symlink,
                    0o777,
                    0,
                    Some(&text_target),
                ),
                Vec::new(),
            ),
            file_entry("mon-paquet/lien/pwned", b"x".to_vec()),
        ],
    );
    added(
        "lien-physique",
        vec![(
            in_header(
                "mon-paquet/copie",
                EntryType::Link,
                0o644,
                0,
                Some("mon-paquet/package-meta-data.xml"),
            ),
            Vec::new(),
        )],
    );
    added(
        "tube",
        vec![(
            in_header("mon-paquet/tube", EntryType::Fifo, 0o644, 0, None),
            Vec::new(),
        )],
    );
    added(
        "peripherique-caractere",
        vec![(
            in_header("mon-paquet/dev", EntryType::Char, 0o644, 0, None),
            Vec::new(),
        )],
    );
    added(
        "peripherique-bloc",
        vec![(
            in_header("mon-paquet/blk", EntryType::Block, 0o644, 0, None),
            Vec::new(),
        )],
    );
    added(
        "setuid",
        vec![(
            in_header("mon-paquet/suid", EntryType::Regular, 0o4755, 1, None),
            b"x".to_vec(),
        )],
    );
    added(
        "setgid",
        vec![(
            in_header("mon-paquet/sgid", EntryType::Regular, 0o2755, 1, None),
            b"x".to_vec(),
        )],
    );
    added(
        "sticky",
        vec![(
            in_header("mon-paquet/stk/", EntryType::Directory, 0o1755, 0, None),
            Vec::new(),
        )],
    );
    added(
        "double",
        vec![
            file_entry("mon-paquet/dbl.txt", b"un".to_vec()),
            file_entry("mon-paquet/dbl.txt", b"deux".to_vec()),
        ],
    );
    let mut refused_items = 0;
    for (i, (name, entries)) in case.iter().enumerate() {
        let path = bench.path(&format!("archives/{i}-mon-paquet-1.0.tar.gz"));
        write_archive(&path, entries, true);
        let mut config = bench.config();
        config.state_directory = bench.path(&format!("etat-{i}"));
        let c = Loader::new(config);
        let r = c.do_load(&[path]).await;
        assert!(
            matches!(r, Err(CompatError::InvalidArchive { .. })),
            "case {name}: ArchiveInvalide expected, got {r:?}"
        );
        assert!(c.set().is_none(), "case {name}: nothing is published");
        refused_items += 1;
    }
    assert_eq!(refused_items, 13);
    // Nothing was created outside the extraction directories.
    let bench_names = all_names(&bench.root);
    for forbidden in ["evil-parent", "evil-profond", "pwned", "evil-abs"] {
        assert!(
            !bench_names.iter().any(|n| n == forbidden),
            "{forbidden} was created"
        );
    }
    assert!(!absolute.join("evil-abs").exists());
    assert!(!target.join("pwned").exists());
    // A hostile archive is discarded alone when another path is valid.
    TestPackage::new("valide").write(&bench.packages());
    let mixed = bench.path("archives/0-mon-paquet-1.0.tar.gz");
    let mut config = bench.config();
    config.state_directory = bench.path("etat-mixte");
    let c = Loader::new(config);
    let e = ok(c.do_load(&[bench.packages(), mixed]).await);
    assert_eq!(names(&e), ["valide"]);
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn archive_bomb_decompression_refused() {
    let bench = Bench::new("bombe");
    let zeros = |n: usize| vec![0u8; n];
    let without_ratio = ArchiveLimits {
        max_report_compression: u32::MAX,
        ..ArchiveLimits::default()
    };
    let mut case: Vec<(&str, ArchiveLimits, Vec<Entry>)> = Vec::new();
    let mut bulk = valid_base();
    bulk.push(file_entry("mon-paquet/gros.bin", zeros(1 << 20)));
    case.push((
        "taille-totale",
        ArchiveLimits {
            max_total_size: 64 * 1024,
            ..without_ratio.clone()
        },
        bulk.clone(),
    ));
    case.push((
        "taille-fichier",
        ArchiveLimits {
            max_file_size: 64 * 1024,
            ..without_ratio.clone()
        },
        bulk,
    ));
    let mut many = valid_base();
    for i in 0..100 {
        many.push(file_entry(&format!("mon-paquet/f/{i}.txt"), b"x".to_vec()));
    }
    case.push((
        "nombre-de-fichiers",
        ArchiveLimits {
            max_files: 20,
            ..without_ratio.clone()
        },
        many,
    ));
    let mut ratio = valid_base();
    ratio.push(file_entry("mon-paquet/zeros.bin", zeros(4 << 20)));
    case.push(("rapport-de-compression", ArchiveLimits::default(), ratio));
    let mut announcement = valid_base();
    announcement.push((
        in_header(
            "mon-paquet/annonce.bin",
            EntryType::Regular,
            0o644,
            6u64 << 30,
            None,
        ),
        Vec::new(),
    ));
    case.push(("taille-annoncee", ArchiveLimits::default(), announcement));
    let mut deep = valid_base();
    let deep_path = format!("mon-paquet/{}x.txt", "a/".repeat(40));
    deep.push(file_entry(&deep_path, b"x".to_vec()));
    case.push(("depth", without_ratio, deep));
    for (i, (name, limits, entries)) in case.iter().enumerate() {
        let path = bench.path(&format!("archives/{i}-mon-paquet-1.0.tar.gz"));
        write_archive(&path, entries, true);
        let mut config = bench.config();
        config.state_directory = bench.path(&format!("etat-{i}"));
        config.archive_limits = limits.clone();
        let state = config.state_directory.clone();
        let c = Loader::new(config);
        let start = Instant::now();
        let r = c.do_load(&[path]).await;
        let duration = start.elapsed();
        assert!(
            matches!(
                r,
                Err(CompatError::InvalidArchive { .. } | CompatError::LimitExceeded { .. })
            ),
            "case {name}: refusal expected, got {r:?}"
        );
        assert!(
            duration < Duration::from_secs(5),
            "case {name}: refusal too slow ({duration:?})"
        );
        let leftovers = all_names(&state.join("paquets"));
        assert!(
            leftovers.is_empty(),
            "case {name}: extraction half published {leftovers:?}"
        );
    }
}

// =============================================================================================
// Property: the loading order respects dependencies
// =============================================================================================

/// Writes the graph into a fresh testbed (in order or
/// reversed) and returns (name, status) in the set's order.
fn load_graph(
    n: usize,
    dependency_list: &[Vec<usize>],
    inverse: bool,
) -> Vec<(String, PackageStatus)> {
    let bench = Bench::new("graphe");
    let mut indices: Vec<usize> = (0..n).collect();
    if inverse {
        indices.reverse();
    }
    for i in indices {
        let mut p = TestPackage::new(&format!("p{i}"));
        for d in &dependency_list[i] {
            p = p.requires(&format!("p{d}"));
        }
        p.write(&bench.packages());
    }
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };
    rt.block_on(async {
        let c = bench.loader();
        match c.do_load(&[bench.packages()]).await {
            Ok(e) => e
                .packages
                .iter()
                .map(|p| (p.state.name.clone(), p.state.status))
                .collect(),
            Err(_) => Vec::new(),
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: NSO-PKG-META-07, BRIEF-TEST-1
    #[test]
    fn prop_ordre_de_chargement_respecte_les_dependances(
        n in 1usize..=8,
        random in prop::collection::vec(0u8..100, 64),
    ) {
        let mut dependency_list: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (i, list) in dependency_list.iter_mut().enumerate() {
            for j in 0..n {
                let draw = random[i * 8 + j];
                if (i != j && draw < 14) || (i == j && draw < 4) {
                    list.push(j);
                }
            }
        }
        // Reachability (Floyd-Warshall): a package is in a cycle if it reaches itself.
        let mut access = vec![vec![false; n]; n];
        for (i, list) in dependency_list.iter().enumerate() {
            for &j in list {
                access[i][j] = true;
            }
        }
        for k in 0..n {
            for i in 0..n {
                for j in 0..n {
                    if access[i][k] && access[k][j] {
                        access[i][j] = true;
                    }
                }
            }
        }
        let en_cycle: Vec<bool> = (0..n).map(|i| access[i][i]).collect();
        let touch: Vec<bool> = (0..n)
            .map(|i| en_cycle[i] || (0..n).any(|j| access[i][j] && en_cycle[j]))
            .collect();

        let direct = load_graph(n, &dependency_list, false);
        let inverse = load_graph(n, &dependency_list, true);
        prop_assert_eq!(direct.len(), n);
        // Identical order for two permuted inputs.
        prop_assert_eq!(&direct, &inverse);
        let position = |name: &str| direct.iter().position(|(m, _)| m == name);
        for i in 0..n {
            let name = format!("p{i}");
            let statut_i = direct.iter().find(|(m, _)| *m == name).map(|(_, s)| *s);
            if en_cycle[i] {
                prop_assert_eq!(statut_i, Some(PackageStatus::Error), "{} is in a cycle", name);
            }
            if !touch[i] {
                prop_assert_eq!(statut_i, Some(PackageStatus::Active), "{} has nothing to do with a cycle", name);
            }
            if statut_i == Some(PackageStatus::Active) {
                for &j in &dependency_list[i] {
                    let dep_item = format!("p{j}");
                    let dep_actif = direct.iter().any(|(m, s)| *m == dep_item && *s == PackageStatus::Active);
                    if dep_actif {
                        prop_assert!(
                            position(&dep_item) < position(&name),
                            "{} must come after {}", name, dep_item
                        );
                    }
                }
            }
        }
    }
}
