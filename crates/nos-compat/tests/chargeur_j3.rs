//! Locked acceptance tests (WP312T): minimal loading of an NSO package in folder
//! (descriptor, YANG source models, templates), template names, loading order and
//! errors.
//!
//! Written against the public API of `nos_compat::loader` and `nos_compat::errors` (WP301 contract,
//! §4). The test packages are built here, in a single temporary
//! folder (process identifier + counter) removed by a `Drop` guard. All fixtures are
//! authored inline by the test.
//!
//! Reading choices:
//!
//! - what the contract fixes is tested exactly: order of the errors
//!   of `Package::do_load`, "smallest ready name first" order, sorting of templates
//!   and models, shape of the keys of `resolve_template_names`, procedure of `load_folder_tolerant`;
//! - the positions of a descriptor error are counted from 1; the line is tested
//!   exactly, the column only within a range (the contract does not say whether
//!   the end of the text is counted before or after the last character);
//! - the first digit of a package name is not tested: the contract (WP301, §4.2) only forbids
//!   a digit right after `_` or `-`; the WP312 spec says "does not start with a digit".

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_compat::errors::CompatError;
use nos_compat::loader::{
    ComponentKind, LoadingResult, Package, PackageComponent, PackageTemplate, load_folder,
    load_folder_tolerant, resolve_template_names, sort, template_content,
};

// ---------------------------------------------------------------------------------------------
// Test tools
// ---------------------------------------------------------------------------------------------

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Single temporary folder, deleted at the end of the test.
struct Bench {
    root: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("nos-wp312t-{}-{n}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        ok(fs::create_dir_all(&root));
        Bench { root }
    }

    /// Path of a testbed element.
    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    /// Writes a file (parent folders are created).
    fn write(&self, relative: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.path(relative);
        if let Some(parent) = path.parent() {
            ok(fs::create_dir_all(parent));
        }
        ok(fs::write(&path, content));
        path
    }

    /// Creates an empty folder.
    fn folder(&self, relative: &str) -> PathBuf {
        let path = self.path(relative);
        ok(fs::create_dir_all(&path));
        path
    }

    /// Creates a minimal package: folder `name` with its descriptor. Returns the package folder.
    fn package(&self, name: &str, required: &[&str]) -> PathBuf {
        self.write(
            &format!("{name}/package-meta-data.xml"),
            descriptor(name, Some("1.0"), required, &[]),
        );
        self.path(name)
    }

    /// Creates a symbolic link `link` (relative to the testbed) to
    /// `target` (absolute path or relative to the link's folder).
    #[cfg(unix)]
    fn link(&self, link: &str, target: &Path) -> PathBuf {
        let path = self.path(link);
        if let Some(parent) = path.parent() {
            ok(fs::create_dir_all(parent));
        }
        ok(std::os::unix::fs::symlink(target, &path));
        path
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Unwraps a result, with a message that shows the error.
fn ok<T, E: Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("unexpected result: {e:?}"),
    }
}

/// Unwraps the error of a result that must fail.
fn error<T: Debug>(r: Result<T, CompatError>) -> CompatError {
    match r {
        Err(e) => e,
        Ok(v) => panic!("an error was expected, received {v:?}"),
    }
}

/// Test descriptor: root `ncs-package`, `name`, `package-version`, `required-package`,
/// `component` (name, optional Python class).
fn descriptor(
    name: &str,
    version: Option<&str>,
    required: &[&str],
    components: &[(&str, Option<&str>)],
) -> String {
    let mut text = String::from("<ncs-package xmlns=\"http://tail-f.com/ns/ncs-packages\">\n");
    text.push_str(&format!("  <name>{name}</name>\n"));
    if let Some(v) = version {
        text.push_str(&format!("  <package-version>{v}</package-version>\n"));
    }
    for r in required {
        text.push_str(&format!(
            "  <required-package><name>{r}</name></required-package>\n"
        ));
    }
    for (nom_composant, class_name) in components {
        text.push_str(&format!(
            "  <component>\n    <name>{nom_composant}</name>\n"
        ));
        match class_name {
            Some(c) => text.push_str(&format!(
                "    <application><python-class-name>{c}</python-class-name></application>\n"
            )),
            None => {
                text.push_str("    <callback><java-class-name>x.Y</java-class-name></callback>\n")
            }
        }
        text.push_str("  </component>\n");
    }
    text.push_str("</ncs-package>\n");
    text
}

/// A package built by hand (no disk), to test `sort` and the names.
fn p(name: &str, required: &[&str]) -> Package {
    Package::new(
        name,
        None,
        PathBuf::from(name),
        required.iter().map(|r| (*r).to_owned()).collect(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

/// A package built by hand with templates (name -> dummy file).
fn p_templates(name: &str, templates: &[&str]) -> Package {
    Package::new(
        name,
        None,
        PathBuf::from(name),
        Vec::new(),
        Vec::new(),
        templates
            .iter()
            .map(|t| PackageTemplate::new(t, PathBuf::from(format!("{name}/templates/{t}.xml"))))
            .collect(),
        Vec::new(),
    )
}

fn names(packages: &[Package]) -> Vec<String> {
    packages.iter().map(|q| q.name().to_owned()).collect()
}

fn text(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn template_names(package: &Package) -> Vec<String> {
    package
        .templates()
        .iter()
        .map(|t| t.name().to_owned())
        .collect()
}

/// Snapshot of a tree: relative path, folder or not, size, modification date.
type Snapshot = Vec<(String, bool, u64, Option<SystemTime>)>;

fn snapshot(root: &Path) -> Snapshot {
    let mut output = Vec::new();
    browse(root, root, &mut output);
    output.sort();
    output
}

fn browse(root: &Path, current: &Path, output: &mut Snapshot) {
    let entries = ok(fs::read_dir(current));
    for entry in entries {
        let entry = ok(entry);
        let path = entry.path();
        let meta = ok(fs::symlink_metadata(&path));
        let mut relative = path
            .strip_prefix(root)
            .map(|r| r.display().to_string())
            .unwrap_or_default();
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&path).map(|c| c.display().to_string());
            relative.push_str(&format!(" -> {}", target.unwrap_or_default()));
        }
        output.push((relative, meta.is_dir(), meta.len(), meta.modified().ok()));
        if meta.is_dir() {
            browse(root, &path, output);
        }
    }
}

/// Very old date on all files and folders (without following links), so
/// that a write, even an identical one, changes the modification date.
fn age(current: &Path) {
    let former = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let entries = ok(fs::read_dir(current));
    for entry in entries {
        let path = ok(entry).path();
        let meta = ok(fs::symlink_metadata(&path));
        if meta.is_dir() {
            age(&path);
        }
        if !meta.file_type().is_symlink()
            && let Ok(f) = fs::File::open(&path)
        {
            let _ = f.set_modified(former);
        }
    }
    if let Ok(f) = fs::File::open(current) {
        let _ = f.set_modified(former);
    }
}

// ---------------------------------------------------------------------------------------------
// Package reading
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-STRUCTURE-01, NSO-PKG-META-01
#[test]
fn package_simple_loading() {
    let bench = Bench::new("simple");
    bench.package("p1", &[]);
    bench.write("p1/src/yang/m.yang", "module m { }");
    bench.write("p1/templates/t.xml", "<config-template/>");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(package.name(), "p1");
    assert_eq!(package.version(), Some("1.0"));
    assert_eq!(package.folder(), bench.path("p1"));
    assert_eq!(package.yang_models(), [bench.path("p1/src/yang/m.yang")]);
    assert_eq!(template_names(&package), text(&["t"]));
    assert_eq!(
        package.templates()[0].file(),
        bench.path("p1/templates/t.xml")
    );
    assert!(package.dependencies().is_empty());
    assert!(package.components().is_empty());

    let all = ok(load_folder(&bench.root));
    assert_eq!(all, vec![package]);
}

// exigence: NSO-PKG-META-01
#[test]
fn descriptor_read_without_namespace_or_order_constraint() {
    let bench = Bench::new("ordre-elements");
    bench.folder("p1");
    // No namespace, elements in another order, unknown elements ignored.
    bench.write(
        "p1/package-meta-data.xml",
        "<?xml version=\"1.0\"?>\n<ncs-package>\n  <component><name>c</name></component>\n  \
         <required-package><name>dep</name></required-package>\n  <inconnu><x>1</x></inconnu>\n  \
         <package-version>2.5</package-version>\n  <name>p1</name>\n</ncs-package>\n",
    );
    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(package.name(), "p1");
    assert_eq!(package.version(), Some("2.5"));
    assert_eq!(package.dependencies(), ["dep".to_owned()]);
    assert_eq!(package.components().len(), 1);
    assert_eq!(package.components()[0].name(), "c");
}

// exigence: NSO-PKG-META-01
#[test]
fn version_absent_gives_none_and_text_kept_as_is() {
    let bench = Bench::new("version");
    bench.write(
        "sans/package-meta-data.xml",
        "<ncs-package><name>sans</name></ncs-package>",
    );
    bench.write(
        "bizarre/package-meta-data.xml",
        descriptor("bizarre", Some("1.0.0-rc.x"), &[], &[]),
    );
    assert_eq!(ok(Package::do_load(&bench.path("sans"))).version(), None);
    assert_eq!(
        ok(Package::do_load(&bench.path("bizarre"))).version(),
        Some("1.0.0-rc.x")
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn required_package_keeps_order_and_once() {
    let bench = Bench::new("requis");
    bench.write(
        "p1/package-meta-data.xml",
        descriptor(
            "p1",
            Some("1.0"),
            &["zeta", "alpha", "zeta", "alpha", "milieu"],
            &[],
        ),
    );
    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(
        package.dependencies(),
        text(&["zeta", "alpha", "milieu"]).as_slice()
    );
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn fxs_files_ignored() {
    let bench = Bench::new("fxs");
    bench.package("p1", &[]);
    bench.write("p1/src/yang/m.yang", "module m { }");
    bench.write("p1/load-dir/m.fxs", [0xff_u8, 0x00, 0xfe, 0x80, 0x01]);
    bench.write("p1/load-dir/autre.fxs", b"anything at all");
    bench.write("p1/src/yang/compile.fxs", [0x00_u8, 0x01]);

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(package.yang_models(), [bench.path("p1/src/yang/m.yang")]);
    assert!(package.templates().is_empty());
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn yang_models_sorted_and_filtered() {
    let bench = Bench::new("yang-tri");
    bench.package("p1", &[]);
    bench.write("p1/src/yang/b.yang", "module b { }");
    bench.write("p1/src/yang/a.yang", "module a { }");
    bench.write("p1/src/yang/c.yang", "module c { }");
    bench.write("p1/src/yang/notes.txt", "not a model");
    bench.write("p1/src/yang/d.yang.bak", "not a model");
    bench.write("p1/src/yang/sous/e.yang", "not read: subfolder");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(
        package.yang_models(),
        [
            bench.path("p1/src/yang/a.yang"),
            bench.path("p1/src/yang/b.yang"),
            bench.path("p1/src/yang/c.yang"),
        ]
    );
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn src_yang_absent_gives_empty_list() {
    let bench = Bench::new("yang-absent");
    bench.package("p1", &[]);
    let package = ok(Package::do_load(&bench.path("p1")));
    assert!(package.yang_models().is_empty());
}

// exigence: NSO-PKG-META-01
#[test]
fn component_python_read_not_executed() {
    let bench = Bench::new("python");
    bench.write(
        "p1/package-meta-data.xml",
        descriptor(
            "p1",
            Some("1.0"),
            &[],
            &[("principal", Some("p1.main.Principal")), ("outil", None)],
        ),
    );
    bench.write(
        "p1/python/p1/main.py",
        "raise SystemExit('must never be launched')\n",
    );

    let package = ok(Package::do_load(&bench.path("p1")));
    let components = package.components();
    assert_eq!(components.len(), 2);

    assert_eq!(components[0].name(), "principal");
    assert_eq!(components[0].kind(), ComponentKind::Python);
    assert_eq!(components[0].python_class(), Some("p1.main.Principal"));
    assert!(!components[0].run());

    assert_eq!(components[1].name(), "outil");
    assert_eq!(components[1].kind(), ComponentKind::Other);
    assert_eq!(components[1].python_class(), None);
    assert!(!components[1].run());
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn authoritative_folder_name() {
    let bench = Bench::new("nom-foi");
    bench.write(
        "p1/package-meta-data.xml",
        descriptor("autre", Some("1.0"), &[], &[]),
    );
    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(package.name(), "autre");

    // Metadata identity drives ordering and dependency resolution.
    bench.write(
        "p2/package-meta-data.xml",
        descriptor("p2", Some("1.0"), &["autre"], &[]),
    );
    let all = ok(load_folder(&bench.root));
    assert_eq!(names(&all), text(&["autre", "p2"]));
}

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn invalid_package_name_refused() {
    let bench = Bench::new("nom-invalide");
    for bad in ["a:b", "a b", "a.b", "é", "a_1", "a-1", "a-_1"] {
        // The metadata name is authoritative; an unusual folder name is accepted.
        bench.write(
            &format!("{bad}/package-meta-data.xml"),
            descriptor("x", Some("1.0"), &[], &[]),
        );
        let package = ok(Package::do_load(&bench.path(bad)));
        assert_eq!(package.name(), "x", "folder {bad}");
    }
}

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn valid_package_name_accepted() {
    let bench = Bench::new("nom-valide");
    for good in [
        "a",
        "A1",
        "a1",
        "example-service",
        "mon_paquet",
        "a_b-c",
        "x-y_z9",
        "a1b2",
        "ned_x-nc-1.0",
    ] {
        bench.package(good, &[]);
        let package = ok(Package::do_load(&bench.path(good)));
        assert_eq!(package.name(), good);
    }
}

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn name_without_element_gives_empty_name() {
    let bench = Bench::new("nom-vide");
    bench.write(
        "p1/package-meta-data.xml",
        "<ncs-package><name></name></ncs-package>",
    );
    let e = error(Package::do_load(&bench.path("p1")));
    assert_eq!(
        e,
        CompatError::InvalidPackageName {
            name: String::new()
        }
    );
    bench.write("p2/package-meta-data.xml", "<ncs-package></ncs-package>");
    let e = error(Package::do_load(&bench.path("p2")));
    assert!(matches!(e, CompatError::InvalidDescriptor { .. }));
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn folder_absent_or_regular_file_gives_package_missing() {
    let bench = Bench::new("introuvable");
    let absent = bench.path("absent");
    assert_eq!(
        error(Package::do_load(&absent)),
        CompatError::MissingPackage { folder: absent }
    );

    let file = bench.write("fichier", "not a folder");
    assert_eq!(
        error(Package::do_load(&file)),
        CompatError::MissingPackage { folder: file }
    );

    // Before any name check: a folder absent under an invalid name is first not found.
    let absent_invalid = bench.path("a:b");
    assert_eq!(
        error(Package::do_load(&absent_invalid)),
        CompatError::MissingPackage {
            folder: absent_invalid
        }
    );
}

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn invalid_name_before_descriptor() {
    let bench = Bench::new("nom-avant-descripteur");
    bench.folder("a:b"); // no descriptor at all
    assert!(matches!(
        error(Package::do_load(&bench.path("a:b"))),
        CompatError::InvalidDescriptor { .. }
    ));
}

// exigence: NSO-PKG-META-01
#[test]
fn descriptor_malformed_error_with_position() {
    let bench = Bench::new("malforme");
    // Closing tag that does not match: error at line 2.
    bench.write(
        "p1/package-meta-data.xml",
        "<ncs-package>\n  <name>p1</oops>\n</ncs-package>\n",
    );
    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::InvalidDescriptor {
            file,
            line,
            column,
            reason,
        } => {
            assert!(file.ends_with("p1/package-meta-data.xml"), "{file:?}");
            assert_eq!(line, Some(2));
            assert!(
                column.is_some_and(|c| (1..=19).contains(&c)),
                "column {column:?}"
            );
            assert!(!reason.is_empty());
        }
        other => panic!("DescripteurInvalide expected, received {other:?}"),
    }

    // Unclosed tag, truncated file: the end of the text (line 2: « ␣␣<name>p1</name> »).
    bench.write(
        "p2/package-meta-data.xml",
        "<ncs-package>\n  <name>p2</name>",
    );
    match error(Package::do_load(&bench.path("p2"))) {
        CompatError::InvalidDescriptor {
            file,
            line,
            column,
            reason,
        } => {
            assert!(file.ends_with("p2/package-meta-data.xml"), "{file:?}");
            assert_eq!(line, Some(2));
            assert!(
                column.is_some_and(|c| (1..=18).contains(&c)),
                "column {column:?}"
            );
            assert!(!reason.is_empty());
        }
        other => panic!("DescripteurInvalide expected, received {other:?}"),
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn position_counted_from_one() {
    let bench = Bench::new("position");
    // Single-line text truncated: line 1, column at least 1.
    bench.write("p1/package-meta-data.xml", "<ncs-package><name>p1</name>");
    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::InvalidDescriptor { line, column, .. } => {
            assert_eq!(line, Some(1));
            assert!(
                column.is_some_and(|c| (1..=28).contains(&c)),
                "column {column:?}"
            );
        }
        other => panic!("DescripteurInvalide expected, received {other:?}"),
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn descriptor_absent_without_position() {
    let bench = Bench::new("descripteur-absent");
    bench.folder("p1");
    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::InvalidDescriptor {
            file,
            line,
            column,
            reason,
        } => {
            assert!(file.ends_with("p1/package-meta-data.xml"), "{file:?}");
            assert_eq!(line, None);
            assert_eq!(column, None);
            assert!(!reason.is_empty());
        }
        other => panic!("DescripteurInvalide expected, received {other:?}"),
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn descriptor_without_name_root_other_doctype_or_too_large_refused() {
    let bench = Bench::new("descripteur-refuses");

    // Without `name`.
    bench.write(
        "sans-nom/package-meta-data.xml",
        "<ncs-package><package-version>1.0</package-version></ncs-package>",
    );
    match error(Package::do_load(&bench.path("sans-nom"))) {
        CompatError::InvalidDescriptor {
            line,
            column,
            reason,
            ..
        } => {
            assert_eq!(line, None);
            assert_eq!(column, None);
            assert!(!reason.is_empty());
        }
        other => panic!("DescripteurInvalide expected, received {other:?}"),
    }

    // Root other than `ncs-package`.
    bench.write(
        "autre-racine/package-meta-data.xml",
        "<package><name>autre-racine</name></package>",
    );
    assert!(matches!(
        error(Package::do_load(&bench.path("autre-racine"))),
        CompatError::InvalidDescriptor { .. }
    ));

    // DOCTYPE.
    bench.write(
        "avec-doctype/package-meta-data.xml",
        "<!DOCTYPE ncs-package>\n<ncs-package><name>avec-doctype</name></ncs-package>",
    );
    assert!(matches!(
        error(Package::do_load(&bench.path("avec-doctype"))),
        CompatError::InvalidDescriptor { .. }
    ));

    // More than 1 MiB (a 2 MiB comment makes the descriptor too large).
    let mut bulk = String::from("<ncs-package><name>gros</name><!--");
    bulk.push_str(&"x".repeat(2 * 1024 * 1024));
    bulk.push_str("--></ncs-package>");
    bench.write("gros/package-meta-data.xml", bulk);
    assert!(matches!(
        error(Package::do_load(&bench.path("gros"))),
        CompatError::InvalidDescriptor { .. }
    ));

    // Empty file.
    bench.write("vide/package-meta-data.xml", "");
    assert!(matches!(
        error(Package::do_load(&bench.path("vide"))),
        CompatError::InvalidDescriptor { .. }
    ));
}

// exigence: NSO-PKG-META-01
#[test]
fn descriptor_arbitrary_bytes_does_not_panic() {
    let bench = Bench::new("octets");
    let attempts: [&[u8]; 5] = [
        &[0xff, 0xfe, 0x00, 0x80, 0xc3],
        b"<ncs-package><name>\xff\xfe</name></ncs-package>",
        b"<<<>>>&&&;;;",
        b"\x00\x00\x00",
        b"<ncs-package><name>x</name><component><application></component></ncs-package>",
    ];
    for (i, bytes) in attempts.iter().enumerate() {
        let name = format!("o{i}");
        bench.write(&format!("{name}/package-meta-data.xml"), bytes);
        // No panic: any result (Ok or typed error) is accepted,
        // but not any error other than those of the contract.
        match Package::do_load(&bench.path(&name)) {
            Ok(package) => assert_eq!(package.name(), name),
            Err(e) => assert!(
                matches!(
                    e,
                    CompatError::InvalidDescriptor { .. } | CompatError::Io { .. }
                ),
                "{e:?}"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn naming_template_subfolders() {
    let bench = Bench::new("nommage");
    bench.package("p1", &[]);
    bench.write("p1/templates/site/pe/tunnel.xml", "<config-template/>");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(template_names(&package), text(&["site/pe/tunnel"]));
    assert_eq!(
        package.templates()[0].file(),
        bench.path("p1/templates/site/pe/tunnel.xml")
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn two_templates_same_name_in_two_folders_do_not_collide() {
    let bench = Bench::new("meme-nom-interne");
    bench.package("p1", &[]);
    bench.write("p1/templates/a.xml", "<un/>");
    bench.write("p1/templates/sub/a.xml", "<deux/>");

    let packages = ok(load_folder(&bench.root));
    assert_eq!(template_names(&packages[0]), text(&["a", "sub/a"]));
    let table = resolve_template_names(&packages);
    assert_eq!(
        table.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "sub/a"]
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn templates_sorted_by_name_in_bytes() {
    let bench = Bench::new("templates-tri");
    bench.package("p1", &[]);
    for file in ["b.xml", "a/z.xml", "a.xml", "B.xml", "a/b/c.xml", "a-b.xml"] {
        bench.write(&format!("p1/templates/{file}"), "<t/>");
    }
    let package = ok(Package::do_load(&bench.path("p1")));
    // Byte order: "-" (0x2d) < "/" (0x2f), uppercase before lowercase.
    assert_eq!(
        template_names(&package),
        text(&["B", "a", "a-b", "a/b/c", "a/z", "b"])
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn conflict_template_name_prefixed() {
    let bench = Bench::new("conflit");
    for name in ["p1", "p2"] {
        bench.package(name, &[]);
        bench.write(
            &format!("{name}/templates/vpn.xml"),
            format!("<config-template id='{name}'/>"),
        );
    }
    let packages = ok(load_folder(&bench.root));
    let table = resolve_template_names(&packages);

    assert_eq!(
        table.keys().map(String::as_str).collect::<Vec<_>>(),
        ["p1:vpn", "p2:vpn"]
    );
    assert!(!table.contains_key("vpn"));
    assert_eq!(table["p1:vpn"].file(), bench.path("p1/templates/vpn.xml"));
    assert_eq!(table["p2:vpn"].file(), bench.path("p2/templates/vpn.xml"));
    // The template's proper name remains the relative path.
    assert_eq!(table["p1:vpn"].name(), "vpn");
}

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn conflict_partial_only_common_names_are_prefixed() {
    let packages = vec![
        p_templates("p1", &["vpn", "seul-p1", "site/vpn"]),
        p_templates("p2", &["vpn", "seul-p2"]),
        p_templates("p3", &["vpn", "site/vpn"]),
    ];
    let table = resolve_template_names(&packages);
    let keys: Vec<&str> = table.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "p1:site/vpn",
            "p1:vpn",
            "p2:vpn",
            "p3:site/vpn",
            "p3:vpn",
            "seul-p1",
            "seul-p2",
        ]
    );
    assert_eq!(
        table["seul-p1"].file(),
        Path::new("p1/templates/seul-p1.xml")
    );
    assert_eq!(table["p3:vpn"].file(), Path::new("p3/templates/vpn.xml"));
}

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn no_conflict_simple_name_preserved() {
    let packages = vec![
        p_templates("p1", &["a", "b"]),
        p_templates("p2", &["c", "sub/a"]),
    ];
    let table = resolve_template_names(&packages);
    assert_eq!(
        table.keys().map(String::as_str).collect::<Vec<_>>(),
        ["a", "b", "c", "sub/a"]
    );
    assert!(resolve_template_names(&[]).is_empty());
}

// exigence: NSO-TEMPLATE-STRUCTURE-05
#[test]
fn prefix_escapes_colons_and_backslashes() {
    // A valid package name never contains one, but the prefix is escaped anyway.
    let packages = vec![
        p_templates("a:b", &["vpn"]),
        p_templates("c\\d", &["vpn"]),
        p_templates("e", &["vpn"]),
    ];
    let table = resolve_template_names(&packages);
    let keys: Vec<&str> = table.keys().map(String::as_str).collect();
    assert_eq!(keys, ["a\\:b:vpn", "c\\\\d:vpn", "e:vpn"]);
    assert_eq!(
        table["a\\:b:vpn"].file(),
        Path::new("a:b/templates/vpn.xml")
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn templates_absent_empty_list() {
    let bench = Bench::new("sans-templates");
    bench.package("p1", &[]);
    bench.write("p1/src/yang/m.yang", "module m { }");
    let package = ok(Package::do_load(&bench.path("p1")));
    assert!(package.templates().is_empty());
    assert!(resolve_template_names(&[package]).is_empty());
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn non_xml_files_ignored() {
    let bench = Bench::new("non-xml");
    bench.package("p1", &[]);
    bench.write("p1/templates/lisez-moi.txt", "not a template");
    bench.write("p1/templates/t.xml", "<config-template/>");
    bench.write("p1/templates/t.xml.bak", "<vieux/>");
    bench.write("p1/templates/sous/notes.md", "# notes");
    bench.write("p1/templates/xml", "without extension");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(template_names(&package), text(&["t"]));
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn file_named_exactly_xml_ignored() {
    let bench = Bench::new("point-xml");
    bench.package("p1", &[]);
    bench.write("p1/templates/.xml", "<t/>");
    bench.write("p1/templates/sub/.xml", "<t/>");
    bench.write("p1/templates/vrai.xml", "<t/>");
    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(template_names(&package), text(&["vrai"]));
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[cfg(unix)]
#[test]
fn file_name_non_utf8_ignored() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bench = Bench::new("non-utf8");
    bench.package("p1", &[]);
    let folder = bench.folder("p1/templates");
    ok(fs::write(
        folder.join(OsStr::from_bytes(b"mauvais-\xff.xml")),
        "<t/>",
    ));
    bench.write("p1/templates/bon.xml", "<t/>");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(template_names(&package), text(&["bon"]));
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn template_content_read() {
    let bench = Bench::new("contenu");
    bench.package("p1", &[]);
    let body = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\">\n  <!-- é à ü — 日本 -->\n</config-template>\n";
    let file = bench.write("p1/templates/t.xml", body);

    let package = ok(Package::do_load(&bench.path("p1")));
    let template = &package.templates()[0];
    assert_eq!(ok(template_content(template)), body);

    // File disappeared after loading: Io naming the path.
    ok(fs::remove_file(&file));
    match error(template_content(template)) {
        CompatError::Io { path, message } => {
            assert_eq!(path, file);
            assert!(!message.is_empty());
        }
        other => panic!("Io expected, received {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-04
#[test]
fn template_content_not_utf8_gives_io() {
    let bench = Bench::new("contenu-non-utf8");
    let file = bench.write("t.xml", [0x3c_u8, 0xff, 0xfe, 0x3e]);
    let template = PackageTemplate::new("t", file.clone());
    match error(template_content(&template)) {
        CompatError::Io { path, .. } => assert_eq!(path, file),
        other => panic!("Io expected, received {other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Loading a folder of packages
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-1
#[test]
fn load_folder_alphabetical_order() {
    let bench = Bench::new("alphabetique");
    for name in ["z", "m", "a"] {
        bench.package(name, &[]);
    }
    let first = ok(load_folder(&bench.root));
    let second = ok(load_folder(&bench.root));
    assert_eq!(names(&first), text(&["a", "m", "z"]));
    assert_eq!(first, second);
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn load_folder_ignores_files_and_folders_without_descriptor() {
    let bench = Bench::new("dossier-ignores");
    bench.package("b", &[]);
    bench.write("fichier-seul.txt", "not a package");
    bench.folder("vide");
    bench.write("sans-descripteur/src/yang/m.yang", "module m { }");
    // An invalid name without a descriptor is not a package: ignored, not an error.
    bench.write("a:b/notes.txt", "nothing");

    let packages = ok(load_folder(&bench.root));
    assert_eq!(names(&packages), text(&["b"]));
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn load_folder_missing_gives_package_not_found() {
    let bench = Bench::new("dossier-absent");
    let absent = bench.path("nulle-part");
    assert_eq!(
        error(load_folder(&absent)),
        CompatError::MissingPackage {
            folder: absent.clone()
        }
    );
    assert!(matches!(
        load_folder_tolerant(&absent),
        Err(CompatError::MissingPackage { .. })
    ));
    let file = bench.write("f", "x");
    assert_eq!(
        error(load_folder(&file)),
        CompatError::MissingPackage { folder: file }
    );
}

// exigence: NSO-PKG-STRUCTURE-01
#[test]
fn load_empty_folder_gives_empty_list() {
    let bench = Bench::new("dossier-vide");
    assert!(ok(load_folder(&bench.root)).is_empty());
    let r = ok(load_folder_tolerant(&bench.root));
    assert!(r.packages.is_empty());
    assert!(r.discarded.is_empty());
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn load_folder_propagates_package_error() {
    let bench = Bench::new("dossier-erreur");
    bench.package("bon", &[]);
    bench.write("casse/package-meta-data.xml", "<ncs-package><name>casse");
    assert!(matches!(
        error(load_folder(&bench.root)),
        CompatError::InvalidDescriptor { .. }
    ));

    let banc2 = Bench::new("dossier-nom-invalide");
    banc2.package("bon", &[]);
    banc2.write("a:b/package-meta-data.xml", "<ncs-package></ncs-package>");
    assert!(matches!(
        error(load_folder(&banc2.root)),
        CompatError::InvalidDescriptor { .. }
    ));
}

// ---------------------------------------------------------------------------------------------
// Loading order
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-07
#[test]
fn order_dependencies_topological() {
    let bench = Bench::new("topologique");
    bench.package("a", &["b"]);
    bench.package("b", &["c"]);
    bench.package("c", &[]);

    let packages = ok(load_folder(&bench.root));
    assert_eq!(names(&packages), text(&["c", "b", "a"]));

    // Same result with `sort` called directly, whatever the input order.
    let a = vec![p("a", &["b"]), p("b", &["c"]), p("c", &[])];
    let b = vec![p("c", &[]), p("b", &["c"]), p("a", &["b"])];
    assert_eq!(names(&ok(sort(a))), text(&["c", "b", "a"]));
    assert_eq!(names(&ok(sort(b))), text(&["c", "b", "a"]));
}

// exigence: NSO-PKG-META-07
#[test]
fn order_smallest_name_ready_first() {
    // No dependency: order of names, whatever the input order.
    let r = ok(sort(vec![p("b", &[]), p("a", &[]), p("c", &[])]));
    assert_eq!(names(&r), text(&["a", "b", "c"]));

    // `a` requires `z`; `b` is independent: b, z, a (not z, a, b nor a, ...).
    let r = ok(sort(vec![p("a", &["z"]), p("b", &[]), p("z", &[])]));
    assert_eq!(names(&r), text(&["b", "z", "a"]));

    // Diamond: a requires b and c, which both require d.
    let r = ok(sort(vec![
        p("a", &["b", "c"]),
        p("b", &["d"]),
        p("c", &["d"]),
        p("d", &[]),
    ]));
    assert_eq!(names(&r), text(&["d", "b", "c", "a"]));

    // Names are compared in bytes: uppercase sorts before lowercase.
    let r = ok(sort(vec![p("b", &[]), p("B", &[]), p("a", &[])]));
    assert_eq!(names(&r), text(&["B", "a", "b"]));
}

// exigence: NSO-PKG-META-07
#[test]
fn order_stable_regardless_of_entry_order() {
    let set = [
        p("e", &["a", "d"]),
        p("d", &["b"]),
        p("c", &[]),
        p("b", &[]),
        p("a", &["c"]),
    ];
    let direct = ok(sort(set.to_vec()));
    let mut inverse = set.to_vec();
    inverse.reverse();
    let reversed = ok(sort(inverse));
    assert_eq!(names(&direct), names(&reversed));
    // c and b are ready first: b, then c; a (requires c); d (requires b); e.
    assert_eq!(names(&direct), text(&["b", "c", "a", "d", "e"]));
    // The returned packages are the given ones, without loss.
    assert_eq!(direct.len(), 5);
}

// exigence: NSO-PKG-META-07
#[test]
fn dependency_missing_rejection() {
    let bench = Bench::new("manquante");
    bench.package("a", &["absent"]);
    assert_eq!(
        error(load_folder(&bench.root)),
        CompatError::MissingDependency {
            package: "a".to_owned(),
            required: "absent".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn dependency_missing_first_package_and_first_dependency() {
    // Packages taken in alphabetical order, dependencies in the descriptor's order.
    let r = sort(vec![p("b", &["q"]), p("a", &["y", "x"])]);
    assert_eq!(
        error(r),
        CompatError::MissingDependency {
            package: "a".to_owned(),
            required: "y".to_owned()
        }
    );

    // A dependency present before the absent one is not returned.
    let r = sort(vec![p("a", &["b", "fantome"]), p("b", &[])]);
    assert_eq!(
        error(r),
        CompatError::MissingDependency {
            package: "a".to_owned(),
            required: "fantome".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn cycle_dependencies_rejection() {
    let bench = Bench::new("cycle");
    bench.package("a", &["b"]);
    bench.package("b", &["a"]);
    assert_eq!(
        error(load_folder(&bench.root)),
        CompatError::DependencyCycle {
            packages: text(&["a", "b"])
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn cycle_dependencies_cycle_order_and_rotation() {
    // Cycle of three, in dependency order: a -> b -> c -> a.
    let r = sort(vec![p("a", &["b"]), p("b", &["c"]), p("c", &["a"])]);
    assert_eq!(
        error(r),
        CompatError::DependencyCycle {
            packages: text(&["a", "b", "c"])
        }
    );

    // Packages outside the cycle are not in it: b requires c, c and d require each other.
    let r = sort(vec![p("b", &["c"]), p("c", &["d"]), p("d", &["c"])]);
    assert_eq!(
        error(r),
        CompatError::DependencyCycle {
            packages: text(&["c", "d"])
        }
    );

    // The cycle is entered by `f` but its names are rotated to
    // start with the smallest: f -> e -> d -> f becomes d, f, e.
    let r = sort(vec![
        p("a", &["f"]),
        p("f", &["e"]),
        p("e", &["d"]),
        p("d", &["f"]),
    ]);
    assert_eq!(
        error(r),
        CompatError::DependencyCycle {
            packages: text(&["d", "f", "e"])
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn auto_dependency_rejected() {
    let bench = Bench::new("auto-dependance");
    bench.package("a", &["a"]);
    assert_eq!(
        error(load_folder(&bench.root)),
        CompatError::DependencyCycle {
            packages: text(&["a"])
        }
    );
    assert_eq!(
        error(sort(vec![p("b", &[]), p("a", &["a"])])),
        CompatError::DependencyCycle {
            packages: text(&["a"])
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn package_duplicate_rejected_before_other_errors() {
    assert_eq!(
        error(sort(vec![p("a", &[]), p("b", &[]), p("a", &[])])),
        CompatError::DuplicatePackage {
            name: "a".to_owned()
        }
    );
    // Error order: DuplicatePackage before MissingDependency.
    assert_eq!(
        error(sort(vec![p("a", &["absent"]), p("a", &[])])),
        CompatError::DuplicatePackage {
            name: "a".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn dependency_missing_before_cycle() {
    // x and y form a cycle; c requires an absent package: the missing dependency comes first.
    let r = sort(vec![p("x", &["y"]), p("y", &["x"]), p("c", &["fantome"])]);
    assert_eq!(
        error(r),
        CompatError::MissingDependency {
            package: "c".to_owned(),
            required: "fantome".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn sort_empty_list_and_package_only() {
    assert!(ok(sort(Vec::new())).is_empty());
    assert_eq!(names(&ok(sort(vec![p("seul", &[])]))), text(&["seul"]));
}

// ---------------------------------------------------------------------------------------------
// Read-only and symbolic links
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-7
#[test]
fn read_only_guarantee() {
    let bench = Bench::new("lecture-seule");
    bench.write(
        "p1/package-meta-data.xml",
        descriptor("p1", Some("1.0"), &["p0"], &[("c", Some("p1.C"))]),
    );
    bench.package("p0", &[]);
    bench.write("p1/src/yang/m.yang", "module m { }");
    bench.write("p1/templates/t.xml", "<config-template/>");
    bench.write("p1/templates/sub/u.xml", "<config-template/>");
    bench.write("p1/load-dir/m.fxs", [1_u8, 2, 3]);
    bench.write("p1/python/p1/main.py", "x = 1\n");
    age(&bench.root);

    let prior = snapshot(&bench.root);
    assert!(prior.len() >= 10, "tree too small: {prior:?}");

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(snapshot(&bench.root), prior, "after Paquet::charger");

    let packages = ok(load_folder(&bench.root));
    assert_eq!(snapshot(&bench.root), prior, "after charger_dossier");

    let tolerant = ok(load_folder_tolerant(&bench.root));
    assert_eq!(
        snapshot(&bench.root),
        prior,
        "after charger_dossier_tolerant"
    );

    let _ = resolve_template_names(&packages);
    for t in package.templates() {
        let _ = ok(template_content(t));
    }
    assert_eq!(snapshot(&bench.root), prior, "after reading the templates");
    assert_eq!(tolerant.packages, packages);
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn symbolic_link_outside_package_refused() {
    let bench = Bench::new("lien-sortant");
    bench.package("p1", &[]);
    let outside = bench.write("dehors/secret.xml", "<secret/>");
    bench.folder("p1/templates");
    bench.link("p1/templates/s.xml", &outside);

    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("p1/templates/s.xml"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }
    assert!(matches!(
        error(load_folder(&bench.root)),
        CompatError::LinkOutOfPackage { .. }
    ));
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn outgoing_links_in_each_part_of_package() {
    let bench = Bench::new("liens-parties");
    let outside_file = bench.write("dehors/f.txt", "<x/>");
    let outside_folder = bench.folder("dehors/d");
    bench.write("dehors/d/t.xml", "<t/>");

    // The descriptor itself is an outgoing link.
    bench.folder("desc");
    bench.link("desc/package-meta-data.xml", &outside_file);
    match error(Package::do_load(&bench.path("desc"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("desc/package-meta-data.xml"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // `templates/` is itself an outgoing link.
    bench.package("tdossier", &[]);
    bench.link("tdossier/templates", &outside_folder);
    match error(Package::do_load(&bench.path("tdossier"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("tdossier/templates"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // `src/yang/` is itself an outgoing link.
    bench.package("ydossier", &[]);
    bench.folder("ydossier/src");
    bench.link("ydossier/src/yang", &outside_folder);
    match error(Package::do_load(&bench.path("ydossier"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("ydossier/src/yang"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // A file of `src/yang` is an outgoing link.
    bench.package("yfichier", &[]);
    bench.folder("yfichier/src/yang");
    bench.link("yfichier/src/yang/m.yang", &outside_file);
    match error(Package::do_load(&bench.path("yfichier"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("yfichier/src/yang/m.yang"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // A subfolder of `templates/` is an outgoing link.
    bench.package("tsous", &[]);
    bench.folder("tsous/templates");
    bench.link("tsous/templates/liendir", &outside_folder);
    match error(Package::do_load(&bench.path("tsous"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("tsous/templates/liendir"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn outgoing_link_by_relative_path_refused() {
    let bench = Bench::new("lien-relatif");
    bench.package("p1", &[]);
    bench.write("dehors.xml", "<d/>");
    bench.folder("p1/templates");
    // Relative target that goes back up outside the package.
    bench.link("p1/templates/r.xml", Path::new("../../dehors.xml"));
    assert!(matches!(
        error(Package::do_load(&bench.path("p1"))),
        CompatError::LinkOutOfPackage { .. }
    ));
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn link_outside_package_examined_before_descriptor() {
    let bench = Bench::new("lien-avant-descripteur");
    let outside = bench.write("dehors/f.xml", "<x/>");
    // Malformed descriptor AND outgoing link: the link is reported first.
    bench.write("p1/package-meta-data.xml", "<ncs-package><name>p1");
    bench.link("p1/templates/s.xml", &outside);
    assert!(matches!(
        error(Package::do_load(&bench.path("p1"))),
        CompatError::LinkOutOfPackage { .. }
    ));

    // The metadata name is authoritative; unsafe package links are still refused.
    bench.package("a:b", &[]);
    bench.link("a:b/templates/s.xml", &outside);
    assert!(matches!(
        error(Package::do_load(&bench.path("a:b"))),
        CompatError::LinkOutOfPackage { .. }
    ));
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn outgoing_links_examined_in_descriptor_templates_yang_and_by_name() {
    let bench = Bench::new("lien-ordre");
    let outside = bench.write("dehors/f.xml", "<x/>");

    // Descriptor before templates.
    bench.folder("p1/templates");
    bench.link("p1/package-meta-data.xml", &outside);
    bench.link("p1/templates/s.xml", &outside);
    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("p1/package-meta-data.xml"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // `templates/` before `src/yang/`.
    bench.package("p2", &[]);
    bench.folder("p2/templates");
    bench.folder("p2/src/yang");
    bench.link("p2/src/yang/m.yang", &outside);
    bench.link("p2/templates/s.xml", &outside);
    match error(Package::do_load(&bench.path("p2"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("p2/templates/s.xml"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }

    // Subfolders traversed in name order: `a` before `b`.
    bench.package("p3", &[]);
    bench.folder("p3/templates/a");
    bench.folder("p3/templates/b");
    bench.link("p3/templates/b/s.xml", &outside);
    bench.link("p3/templates/a/s.xml", &outside);
    match error(Package::do_load(&bench.path("p3"))) {
        CompatError::LinkOutOfPackage { path } => {
            assert!(path.ends_with("p3/templates/a/s.xml"), "{path:?}");
        }
        other => panic!("LienHorsPaquet expected, received {other:?}"),
    }
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn link_broken_gives_io_with_link_path() {
    let bench = Bench::new("lien-casse");
    bench.package("p1", &[]);
    bench.folder("p1/templates");
    bench.link("p1/templates/c.xml", Path::new("n-existe-pas.xml"));
    match error(Package::do_load(&bench.path("p1"))) {
        CompatError::Io { path, message } => {
            assert!(path.ends_with("p1/templates/c.xml"), "{path:?}");
            assert!(!message.is_empty());
        }
        other => panic!("Io expected, received {other:?}"),
    }
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn link_remains_in_package_accepted_for_file_and_folder_not_traversed() {
    let bench = Bench::new("lien-interne");
    bench.package("p1", &[]);
    bench.write("p1/templates/reel.xml", "<reel/>");
    bench.write("p1/templates/dossier/x.xml", "<x/>");
    // File link to a file of the package: accepted and seen as a template.
    bench.link("p1/templates/alias.xml", Path::new("reel.xml"));
    // Link to a subfolder (an internal one too): not traversed, no loop.
    bench.link("p1/templates/lien-dossier", Path::new("dossier"));
    bench.link("p1/templates/dossier/boucle", Path::new(".."));

    let package = ok(Package::do_load(&bench.path("p1")));
    assert_eq!(
        template_names(&package),
        text(&["alias", "dossier/x", "reel"])
    );
    let alias = package.templates().iter().find(|t| t.name() == "alias");
    assert_eq!(
        alias.map(|t| ok(template_content(t))),
        Some("<reel/>".to_owned())
    );
}

// exigence: NSO-PKG-STRUCTURE-01
#[cfg(unix)]
#[test]
fn load_folder_accepts_links_to_packages() {
    // NSO `packages/` layout: symbolic links to the package folders.
    let bench = Bench::new("dispo-packages");
    let real = bench.folder("depot/mon-paquet");
    bench.write(
        "depot/mon-paquet/package-meta-data.xml",
        descriptor("mon-paquet", Some("3.0"), &[], &[]),
    );
    bench.write("depot/mon-paquet/templates/t.xml", "<t/>");
    bench.write("depot/mon-paquet/src/yang/m.yang", "module m { }");
    bench.folder("packages");
    bench.link("packages/mon-paquet", &real);

    let packages = ok(load_folder(&bench.path("packages")));
    assert_eq!(names(&packages), text(&["mon-paquet"]));
    assert_eq!(packages[0].version(), Some("3.0"));
    assert_eq!(template_names(&packages[0]), text(&["t"]));
    assert_eq!(packages[0].folder(), bench.path("packages/mon-paquet"));
    assert_eq!(
        packages[0].yang_models(),
        [bench.path("packages/mon-paquet/src/yang/m.yang")]
    );
}

// ---------------------------------------------------------------------------------------------
// Tolerant loading
// ---------------------------------------------------------------------------------------------

fn discarded_names(r: &LoadingResult) -> Vec<&str> {
    r.discarded.iter().map(|(n, _)| n.as_str()).collect()
}

// exigence: BRIEF-TEST-1
#[test]
fn tolerant_without_default_gives_same_result_as_load_folder() {
    let bench = Bench::new("tolerant-sain");
    bench.package("a", &["b"]);
    bench.package("b", &[]);
    bench.package("c", &[]);
    bench.write("fichier.txt", "ignored");
    bench.folder("sans-descripteur");

    let r = ok(load_folder_tolerant(&bench.root));
    assert!(r.discarded.is_empty(), "{:?}", r.discarded);
    assert_eq!(r.packages, ok(load_folder(&bench.root)));
    assert_eq!(names(&r.packages), text(&["b", "a", "c"]));
}

// exigence: BRIEF-TEST-1
#[test]
fn tolerant_failing_package_discarded_and_signaled_others_loaded() {
    let bench = Bench::new("tolerant-defaillants");
    bench.package("bon-a", &[]);
    bench.package("bon-b", &[]);
    bench.write(
        "m-casse/package-meta-data.xml",
        "<ncs-package><name>m-casse",
    );
    bench.write(
        "b-sans-nom/package-meta-data.xml",
        "<ncs-package></ncs-package>",
    );
    bench.write("a:b/package-meta-data.xml", "<ncs-package><name>a:b");

    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["bon-a", "bon-b"]));
    // Subfolders in name order: "a:b", "b-sans-nom", "m-casse".
    assert_eq!(discarded_names(&r), ["a:b", "b-sans-nom", "m-casse"]);
    assert!(matches!(
        r.discarded[0].1,
        CompatError::InvalidDescriptor { .. }
    ));
    assert!(matches!(
        r.discarded[1].1,
        CompatError::InvalidDescriptor { .. }
    ));
    assert!(matches!(
        r.discarded[2].1,
        CompatError::InvalidDescriptor { .. }
    ));
}

// exigence: BRIEF-TEST-1
#[cfg(unix)]
#[test]
fn tolerant_outgoing_link_discards_only_package() {
    let bench = Bench::new("tolerant-lien");
    bench.package("bon", &[]);
    bench.package("fuite", &[]);
    let outside = bench.write("dehors.xml", "<x/>");
    bench.folder("fuite/templates");
    bench.link("fuite/templates/s.xml", &outside);

    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["bon"]));
    assert_eq!(discarded_names(&r), ["fuite"]);
    assert!(matches!(
        r.discarded[0].1,
        CompatError::LinkOutOfPackage { .. }
    ));
}

// exigence: NSO-PKG-META-07
#[test]
fn tolerant_dependency_missing_removed_then_order_recalculated() {
    let bench = Bench::new("tolerant-manquante");
    // `b` requires an absent package; `c` requires `b` (removed in turn); `m` requires `z`.
    bench.package("b", &["fantome"]);
    bench.package("c", &["b"]);
    bench.package("m", &["z"]);
    bench.package("z", &[]);
    bench.package("a", &[]);

    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["a", "z", "m"]));
    assert_eq!(discarded_names(&r), ["b", "c"]);
    assert_eq!(
        r.discarded[0].1,
        CompatError::MissingDependency {
            package: "b".to_owned(),
            required: "fantome".to_owned()
        }
    );
    assert_eq!(
        r.discarded[1].1,
        CompatError::MissingDependency {
            package: "c".to_owned(),
            required: "b".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn tolerant_requesting_failing_package_is_also_removed() {
    let bench = Bench::new("tolerant-requiert-casse");
    bench.write("casse/package-meta-data.xml", "<ncs-package><name>casse");
    bench.package("depend", &["casse"]);
    bench.package("libre", &[]);

    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["libre"]));
    // The loading defect first, then the package that depended on it.
    assert_eq!(discarded_names(&r), ["casse", "depend"]);
    assert!(matches!(
        r.discarded[0].1,
        CompatError::InvalidDescriptor { .. }
    ));
    assert_eq!(
        r.discarded[1].1,
        CompatError::MissingDependency {
            package: "depend".to_owned(),
            required: "casse".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn tolerant_cycle_removes_all_cycle_packages() {
    let bench = Bench::new("tolerant-cycle");
    bench.package("x", &["y"]);
    bench.package("y", &["x"]);
    bench.package("w", &["x"]); // requires a member of the cycle: removed afterwards
    bench.package("sain", &[]);

    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["sain"]));
    assert_eq!(r.discarded.len(), 3, "{:?}", r.discarded);

    // The two members of the cycle carry the same cycle error.
    let mut members: Vec<&str> = r.discarded[..2].iter().map(|(n, _)| n.as_str()).collect();
    members.sort_unstable();
    assert_eq!(members, ["x", "y"]);
    for (_, e) in &r.discarded[..2] {
        assert_eq!(
            *e,
            CompatError::DependencyCycle {
                packages: text(&["x", "y"])
            }
        );
    }

    // Then the package that depended on it.
    assert_eq!(r.discarded[2].0, "w");
    assert_eq!(
        r.discarded[2].1,
        CompatError::MissingDependency {
            package: "w".to_owned(),
            required: "x".to_owned()
        }
    );
}

// exigence: NSO-PKG-META-07
#[test]
fn tolerant_auto_dependency_removed() {
    let bench = Bench::new("tolerant-auto");
    bench.package("soi", &["soi"]);
    bench.package("autre", &[]);
    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["autre"]));
    assert_eq!(discarded_names(&r), ["soi"]);
    assert_eq!(
        r.discarded[0].1,
        CompatError::DependencyCycle {
            packages: text(&["soi"])
        }
    );
}

// exigence: BRIEF-PROD-7
#[test]
fn tolerant_does_not_modify_disk_even_with_defaults() {
    let bench = Bench::new("tolerant-lecture-seule");
    bench.package("bon", &[]);
    bench.package("manque", &["fantome"]);
    bench.write("casse/package-meta-data.xml", "<ncs-package>");
    bench.write("bon/templates/t.xml", "<t/>");
    age(&bench.root);

    let prior = snapshot(&bench.root);
    let r = ok(load_folder_tolerant(&bench.root));
    assert_eq!(names(&r.packages), text(&["bon"]));
    assert_eq!(r.discarded.len(), 2);
    assert_eq!(snapshot(&bench.root), prior);
}

// ---------------------------------------------------------------------------------------------
// Hand construction (no disk)
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-01
#[test]
fn package_built_by_hand_does_not_touch_disk() {
    let templates = vec![PackageTemplate::new(
        "t",
        PathBuf::from("/n/existe/pas/t.xml"),
    )];
    let components = vec![PackageComponent::new(
        "c",
        ComponentKind::Python,
        Some("m.C"),
    )];
    let package = Package::new(
        "a:b invalide",
        Some("9"),
        PathBuf::from("/n/existe/pas"),
        text(&["x"]),
        vec![PathBuf::from("/n/existe/pas/m.yang")],
        templates,
        components,
    );
    assert_eq!(package.name(), "a:b invalide");
    assert_eq!(package.version(), Some("9"));
    assert_eq!(package.dependencies(), ["x".to_owned()]);
    assert_eq!(package.templates().len(), 1);
    assert_eq!(package.components()[0].python_class(), Some("m.C"));
    assert!(!package.components()[0].run());

    let table: BTreeMap<String, PackageTemplate> = resolve_template_names(&[package]);
    assert_eq!(table.keys().map(String::as_str).collect::<Vec<_>>(), ["t"]);
}
