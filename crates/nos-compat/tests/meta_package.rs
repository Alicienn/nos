//! Locked acceptance tests (WP610T): reading of `package-meta-data.xml` (`read_meta`,
//! `read_package_directory`, `parse_archive_name`, `compare_versions`, `Version`,
//! `validate_package_name`, `MetaPackage::supported_ned_id`).
//!
//! Written against the public API of `nos_compat::meta_package` and `nos_compat::errors` (contract
//! WP601, `agentwork/proposals/contrats/WP601-contrat-j6-compat.md`, § 2). All XML files
//! are written here by the project (`NSO-PKG-META-01`). Package, component and address
//! identifiers are synthetic fixtures. Hostile inputs (entities, huge files, symbolic links and
//! named pipes) are generated during the test in a temporary folder.
//!
//! Reading choices, for the points where the contract leaves room (the most cautious is kept):
//!
//! - errors are compared only by their structured fields (variant, element, line,
//!   column, file), never by their text (except to check that secret content is not
//!   copied into a message);
//! - `OutOfOrderItem`: the contract says "the element found too early", the WP610T spec gives
//!   `element: "name"` for `package-version` written before `name`; both readings are accepted
//!   (the faulty element is one of the two swapped elements);
//! - size and depth limits are checked with wide time margins (5 s
//!   for a targeted budget of one second) because the machine may be loaded;
//! - cases where the contract does not decide (root without `xmlns`, child element in another
//!   namespace, backslash in an expression, UTF-8 BOM) are not tested.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as Ord2};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nos_compat::errors::CompatError;
use nos_compat::meta_package::{
    ApplicationLanguage, CallbackModel, Component, ComponentKind, CompressionArchive, ConfigPython,
    DefinitionApplication, DefinitionCallback, DefinitionNed, DefinitionUpgrade, META_MAX_DEPTH,
    META_NAMESPACE, META_SIZE_MAX, MetaPackage, NedIdentity, NedKind, RequiredPackage,
    TemplateLoadingMode, Version, compare_versions, parse_archive_name, read_meta,
    read_package_directory, validate_package_name,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

// ---------------------------------------------------------------------------------------------
// Test tools
// ---------------------------------------------------------------------------------------------

/// File name given to `read_meta` for the errors.
const ORIGIN: &str = "mon-paquet/package-meta-data.xml";

/// Wide time margin for the "under one second" checks.
const MARGIN: Duration = Duration::from_secs(5);

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Single temporary folder, deleted at the end of the test.
struct Bench {
    root: PathBuf,
}

impl Bench {
    fn new(label: &str) -> Bench {
        let n = COUNTER.fetch_add(1, Ord2::SeqCst);
        let root =
            std::env::temp_dir().join(format!("nos-wp610t-{}-{n}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        ok(fs::create_dir_all(&root));
        Bench { root }
    }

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

    /// Writes `<folder>/package-meta-data.xml` and returns the folder.
    fn package(&self, folder: &str, xml: &str) -> PathBuf {
        self.write(&format!("{folder}/package-meta-data.xml"), xml);
        self.path(folder)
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

/// Unwraps an error; fails if the result is a success.
fn error<T: Debug>(r: Result<T, CompatError>) -> CompatError {
    match r {
        Ok(v) => panic!("an error was expected, got: {v:?}"),
        Err(e) => e,
    }
}

/// Document `ncs-package` in the model's namespace.
fn root(body: &str) -> String {
    format!(r#"<ncs-package xmlns="{META_NAMESPACE}">{body}</ncs-package>"#)
}

/// Minimal document (name `mon-package`, version `1.0`) followed by `extra`.
fn base(extra: &str) -> String {
    root(&format!(
        "<name>mon-paquet</name><package-version>1.0</package-version>{extra}"
    ))
}

/// Minimal document with a component whose content (after `<name>`) is `content`.
fn with_component(content: &str) -> String {
    base(&format!(
        "<component><name>comp</name>{content}</component>"
    ))
}

fn read(xml: &str) -> Result<MetaPackage, CompatError> {
    read_meta(xml.as_bytes(), Path::new(ORIGIN))
}

/// Version written as text, assumed well formed.
fn v(text: &str) -> Version {
    ok(Version::parse(text))
}

fn texts(versions: &[Version]) -> Vec<String> {
    versions.iter().map(|x| x.text().to_owned()).collect()
}

/// Element named by a `MetaInvalid` (`None` for any other error).
fn element_of(e: &CompatError) -> Option<&str> {
    match e {
        CompatError::MetaInvalid { element, .. } => element.as_deref(),
        _ => None,
    }
}

fn is_meta_invalid(e: &CompatError) -> bool {
    matches!(e, CompatError::MetaInvalid { .. })
}

/// Line and column of a `MetaInvalid`.
fn position_of(e: &CompatError) -> (Option<u32>, Option<u32>) {
    match e {
        CompatError::MetaInvalid { line, column, .. } => (*line, *column),
        _ => (None, None),
    }
}

/// Element and "expected after" of a `OutOfOrderItem`.
fn out_of_order_of(e: &CompatError) -> Option<(&str, &str)> {
    match e {
        CompatError::OutOfOrderItem {
            element,
            expected_after,
            ..
        } => Some((element.as_str(), expected_after.as_str())),
        _ => None,
    }
}

/// Reads a document that contains `<supported-ned-id-match>expr</...>`.
fn read_expression(expr: &str) -> Result<MetaPackage, CompatError> {
    read(&base(&format!(
        "<supported-ned-id-match>{expr}</supported-ned-id-match>"
    )))
}

/// Runs `f` in a thread and returns its result, or `None` if it does not finish within the margin
/// (guards against a read that blocks on a named pipe).
fn with_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(10)).ok()
}

/// A complete file: all model fields, in order. Package and NED invented.
const COMPLETE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- test package invented by the project -->
<ncs-package xmlns="http://tail-f.com/ns/ncs-packages"
             xmlns:rs="urn:exemple:ned:reseau">
  <name>mon-paquet</name>
  <package-version>2.3.1</package-version>
  <display-name>My package</display-name>
  <description>Invented package for the tests</description>
  <ncs-min-version>5.7</ncs-min-version>
  <ncs-min-version>6.1</ncs-min-version>
  <ncs-max-version>6.4</ncs-max-version>
  <single-sign-on-url>https://sso.exemple.test/entree</single-sign-on-url>
  <python-package>
    <vm-name>vm-partagee</vm-name>
    <callpoint-model>threading</callpoint-model>
  </python-package>
  <directory>./etat/paquets/mon-paquet</directory>
  <templates>gabarit-un</templates>
  <templates>gabarit-deux</templates>
  <template-loading-mode>relaxed</template-loading-mode>
  <supported-ned-id>
    rs:ned-reseau
  </supported-ned-id>
  <supported-ned-id-match>urn:exemple:ned:reseau:ned-.*</supported-ned-id-match>
  <required-package>
    <name>outils</name>
    <min-version>1.0</min-version>
    <max-version>2.0</max-version>
  </required-package>
  <required-package>
    <name>base</name>
    <min-version>3.1</min-version>
  </required-package>
  <component>
    <name>ned-reseau</name>
    <description>NED NETCONF</description>
    <ned>
      <netconf><ned-id>rs:ned-reseau</ned-id></netconf>
      <device><vendor>Acme</vendor></device>
    </ned>
  </component>
  <component>
    <name>rappels</name>
    <callback><java-class-name>com.exemple.Un</java-class-name></callback>
  </component>
  <component>
    <name>appli</name>
    <application>
      <python-class-name>mon_paquet.main.Main</python-class-name>
      <start-phase>phase1</start-phase>
    </application>
  </component>
</ncs-package>
"#;

// ---------------------------------------------------------------------------------------------
// Reading: model fields
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-01, BRIEF-JUR-1
#[test]
fn meta_minimal_name_and_version() {
    let m = ok(read(&base("")));
    assert_eq!(m.name, "mon-paquet");
    assert_eq!(m.version.text(), "1.0");
    assert_eq!(m.version, v("1.0"));
    assert!(m.python.is_none());
    assert!(m.components.is_empty());
    assert!(m.templates.is_empty());
    assert!(m.ncs_min_version.is_empty() && m.ncs_max_version.is_empty());
    assert!(m.ned_id_supported.is_empty() && m.ned_id_expressions.is_empty());
    assert!(m.required_packages.is_empty());
    assert_eq!(m.mode_templates, TemplateLoadingMode::Strict);
    // All optional fields are absent: equal to the minimal constructor.
    assert_eq!(m, MetaPackage::new("mon-paquet", v("1.0")));
}

// exigence: NSO-PKG-META-01, NSO-PKG-META-04, NSO-PKG-META-05, NSO-PKG-META-06, NSO-PKG-META-07, NSO-PKG-META-08, NSO-PKG-VERSION-01, NSO-PKG-COMPOSANT-01, BRIEF-JUR-1
#[test]
fn meta_complete_all_fields() {
    let m = ok(read(COMPLETE));
    assert_eq!(m.name, "mon-paquet");
    assert_eq!(m.version.text(), "2.3.1");
    assert_eq!(m.display_name.as_deref(), Some("My package"));
    assert_eq!(
        m.description.as_deref(),
        Some("Invented package for the tests")
    );
    assert_eq!(
        m.unique_authentication_address.as_deref(),
        Some("https://sso.exemple.test/entree")
    );
    assert_eq!(texts(&m.ncs_min_version), vec!["5.7", "6.1"]);
    assert_eq!(texts(&m.ncs_max_version), vec!["6.4"]);
    assert_eq!(
        m.python,
        Some(ConfigPython {
            vm_name: "vm-partagee".to_owned(),
            callback_model: CallbackModel::Threading,
        })
    );
    assert_eq!(m.directory.as_deref(), Some("./etat/paquets/mon-paquet"));
    assert_eq!(m.templates, vec!["gabarit-un", "gabarit-deux"]);
    assert_eq!(m.mode_templates, TemplateLoadingMode::Releases);
    // The element text is trimmed and the prefix `rs` is resolved by the root.
    assert_eq!(
        m.ned_id_supported,
        vec![NedIdentity::new("urn:exemple:ned:reseau", "ned-reseau")]
    );
    assert_eq!(
        m.ned_id_expressions,
        vec!["urn:exemple:ned:reseau:ned-.*".to_owned()]
    );
    assert_eq!(
        m.required_packages,
        vec![
            RequiredPackage {
                name: "outils".to_owned(),
                version_min: Some(v("1.0")),
                version_max: Some(v("2.0")),
            },
            RequiredPackage {
                name: "base".to_owned(),
                version_min: Some(v("3.1")),
                version_max: None,
            },
        ]
    );
    assert_eq!(m.components.len(), 3);
    assert_eq!(
        m.components[0],
        Component {
            name: "ned-reseau".to_owned(),
            description: Some("NED NETCONF".to_owned()),
            kind: ComponentKind::Ned(DefinitionNed {
                kind: NedKind::Netconf,
                ned_id: Some(NedIdentity::new("urn:exemple:ned:reseau", "ned-reseau")),
                provider: Some("Acme".to_owned()),
                java_class: None,
            }),
        }
    );
    assert_eq!(
        m.components[1],
        Component {
            name: "rappels".to_owned(),
            description: None,
            kind: ComponentKind::Callback(DefinitionCallback {
                classes_java: vec!["com.exemple.Un".to_owned()],
            }),
        }
    );
    assert_eq!(
        m.components[2],
        Component {
            name: "appli".to_owned(),
            description: None,
            kind: ComponentKind::Application(DefinitionApplication {
                language: ApplicationLanguage::Python,
                class_name: "mon_paquet.main.Main".to_owned(),
                startup_phase: Some("phase1".to_owned()),
            }),
        }
    );
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_python_default_values() {
    let expected_default = Some(ConfigPython {
        vm_name: "mon-paquet".to_owned(),
        callback_model: CallbackModel::Threading,
    });
    // Empty element, two writes.
    let a = ok(read(&base("<python-package/>")));
    assert_eq!(a.python, expected_default);
    let b = ok(read(&base("<python-package></python-package>")));
    assert_eq!(b.python, expected_default);
    // `vm-name` alone: the callback model keeps its default.
    let c = ok(read(&base(
        "<python-package><vm-name>ma-vm</vm-name></python-package>",
    )));
    assert_eq!(
        c.python,
        Some(ConfigPython {
            vm_name: "ma-vm".to_owned(),
            callback_model: CallbackModel::Threading,
        })
    );
    // `callpoint-model` alone: the VM name is that of the package.
    let d = ok(read(&base(
        "<python-package><callpoint-model>multiprocessing</callpoint-model></python-package>",
    )));
    assert_eq!(
        d.python,
        Some(ConfigPython {
            vm_name: "mon-paquet".to_owned(),
            callback_model: CallbackModel::Multiprocessing,
        })
    );
    // Without the block: no Python.
    assert!(ok(read(&base(""))).python.is_none());
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_callpoint_multiprocessing_read() {
    let m = ok(read(&base(
        "<python-package><vm-name>vm-mp</vm-name><callpoint-model>multiprocessing</callpoint-model></python-package>",
    )));
    assert_eq!(
        m.python,
        Some(ConfigPython {
            vm_name: "vm-mp".to_owned(),
            callback_model: CallbackModel::Multiprocessing,
        })
    );
    let t = ok(read(&base(
        "<python-package><callpoint-model>threading</callpoint-model></python-package>",
    )));
    assert_eq!(
        t.python.map(|p| p.callback_model),
        Some(CallbackModel::Threading)
    );
    let e = error(read(&base(
        "<python-package><callpoint-model>processus</callpoint-model></python-package>",
    )));
    assert_eq!(element_of(&e), Some("callpoint-model"));
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_vm_name_alphabet_and_length() {
    let with = |name: &str| {
        read(&base(&format!(
            "<python-package><vm-name>{name}</vm-name></python-package>"
        )))
    };
    // Bounds: 64 bytes at most, alphabet `A-Z a-z 0-9 _ - .`, never `/` or `..` at the start.
    let limit = "a".repeat(64);
    let m = ok(with(&limit));
    assert_eq!(m.python.map(|p| p.vm_name), Some(limit));
    assert!(with("Vm_1.2-x").is_ok());
    for bad in ["a/b", "../x", "a b", "", "é"] {
        let e = error(with(bad));
        assert_eq!(element_of(&e), Some("vm-name"), "name {bad:?}");
    }
    let too_long = "a".repeat(65);
    let e = error(with(&too_long));
    assert_eq!(element_of(&e), Some("vm-name"));
}

// exigence: NSO-PKG-META-05
#[test]
fn meta_templates_and_loading_mode() {
    // Without `template-loading-mode`: strict.
    let a = ok(read(&base(
        "<templates>gabarit-a</templates><templates>gabarit-b</templates>",
    )));
    assert_eq!(a.templates, vec!["gabarit-a", "gabarit-b"]);
    assert_eq!(a.mode_templates, TemplateLoadingMode::Strict);
    let b = ok(read(&base(
        "<template-loading-mode>strict</template-loading-mode>",
    )));
    assert_eq!(b.mode_templates, TemplateLoadingMode::Strict);
    let c = ok(read(&base(
        "<template-loading-mode>relaxed</template-loading-mode>",
    )));
    assert_eq!(c.mode_templates, TemplateLoadingMode::Releases);
    assert!(c.templates.is_empty());
    let e = error(read(&base(
        "<template-loading-mode>tolerant</template-loading-mode>",
    )));
    assert_eq!(element_of(&e), Some("template-loading-mode"));
}

// ---------------------------------------------------------------------------------------------
// Reading: components
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-COMPOSANT-04
#[test]
fn meta_component_python_application() {
    let m = ok(read(&base(
        "<component><name>appli</name><description>Application</description><application><python-class-name>mon_paquet.main.Main</python-class-name><start-phase>phase2</start-phase></application></component>",
    )));
    assert_eq!(m.components.len(), 1);
    let c = &m.components[0];
    assert_eq!(c.name, "appli");
    assert_eq!(c.description.as_deref(), Some("Application"));
    assert_eq!(
        c.kind,
        ComponentKind::Application(DefinitionApplication {
            language: ApplicationLanguage::Python,
            class_name: "mon_paquet.main.Main".to_owned(),
            startup_phase: Some("phase2".to_owned()),
        })
    );
    assert_eq!(c.kind.label(), "application-python");
    // Without a startup phase: `None`.
    let s = ok(read(&with_component(
        "<application><python-class-name>Simple</python-class-name></application>",
    )));
    assert_eq!(
        s.components[0].kind,
        ComponentKind::Application(DefinitionApplication {
            language: ApplicationLanguage::Python,
            class_name: "Simple".to_owned(),
            startup_phase: None,
        })
    );
}

// exigence: NSO-PKG-COMPOSANT-04
#[test]
fn meta_python_class_name_alphabet() {
    let with = |class_name: &str| {
        read(&with_component(&format!(
            "<application><python-class-name>{class_name}</python-class-name></application>"
        )))
    };
    assert!(with("_priv.Classe_2").is_ok());
    for bad in ["a b", "1x", "a..b", "a.", ".a", "", "a-b", "a/b"] {
        let e = error(with(bad));
        assert_eq!(element_of(&e), Some("python-class-name"), "class {bad:?}");
    }
    // Length: 256 bytes at most.
    assert!(with(&"a".repeat(256)).is_ok());
    let e = error(with(&"a".repeat(257)));
    assert_eq!(element_of(&e), Some("python-class-name"));
}

// exigence: NSO-PKG-COMPOSANT-05
#[test]
fn meta_component_python_upgrade() {
    let m = ok(read(&with_component(
        "<upgrade><python-class-name>mon_paquet.maj.Maj</python-class-name></upgrade>",
    )));
    assert_eq!(m.components.len(), 1);
    assert_eq!(
        m.components[0].kind,
        ComponentKind::Upgrade(DefinitionUpgrade {
            language: ApplicationLanguage::Python,
            class_name: "mon_paquet.maj.Maj".to_owned(),
        })
    );
    assert_eq!(m.components[0].kind.label(), "upgrade-python");
    // Java version: also read (the loader will reject or ignore it).
    let j = ok(read(&with_component(
        "<upgrade><java-class-name>com.exemple.Maj</java-class-name></upgrade>",
    )));
    assert_eq!(
        j.components[0].kind,
        ComponentKind::Upgrade(DefinitionUpgrade {
            language: ApplicationLanguage::Java,
            class_name: "com.exemple.Maj".to_owned(),
        })
    );
    assert_eq!(j.components[0].kind.label(), "upgrade-java");
}

// exigence: NSO-PKG-NEDID-04, NSO-PKG-COMPOSANT-02
#[test]
fn meta_component_ned_netconf_ned_id_resolved() {
    let m = ok(read(&with_component(
        r#"<ned><netconf><ned-id xmlns:x="urn:exemple:ned-id:routeur-1.1">
              x:routeur-1.1
            </ned-id></netconf><device><vendor>Acme</vendor></device></ned>"#,
    )));
    assert_eq!(m.components.len(), 1);
    assert_eq!(
        m.components[0].kind,
        ComponentKind::Ned(DefinitionNed {
            kind: NedKind::Netconf,
            ned_id: Some(NedIdentity::new(
                "urn:exemple:ned-id:routeur-1.1",
                "routeur-1.1"
            )),
            provider: Some("Acme".to_owned()),
            java_class: None,
        })
    );
    assert_eq!(m.components[0].kind.label(), "ned-netconf");
    // Without `device` or `ned-id` (both are optional for NETCONF).
    let s = ok(read(&with_component("<ned><netconf/></ned>")));
    assert_eq!(
        s.components[0].kind,
        ComponentKind::Ned(DefinitionNed {
            kind: NedKind::Netconf,
            ned_id: None,
            provider: None,
            java_class: None,
        })
    );
}

// exigence: NSO-PKG-NEDID-04
#[test]
fn meta_ned_id_prefix_declared_higher() {
    let xml = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages" xmlns:a="urn:exemple:a" xmlns:b="urn:exemple:b">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id>a:ned-un</supported-ned-id>
<supported-ned-id>b:ned-deux</supported-ned-id>
<supported-ned-id xmlns:a="urn:exemple:autre">a:ned-trois</supported-ned-id>
<supported-ned-id>a:ned-quatre</supported-ned-id>
</ncs-package>"#;
    let m = ok(read(xml));
    assert_eq!(
        m.ned_id_supported,
        vec![
            NedIdentity::new("urn:exemple:a", "ned-un"),
            NedIdentity::new("urn:exemple:b", "ned-deux"),
            // Redeclared on the element: the nearest scope wins.
            NedIdentity::new("urn:exemple:autre", "ned-trois"),
            // The prefix regains its value from the root after the element.
            NedIdentity::new("urn:exemple:a", "ned-quatre"),
        ]
    );
    // Prefix never declared: error with position (line 4 of the file).
    let unknown = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id>z:ned-inconnu</supported-ned-id>
</ncs-package>"#;
    let e = error(read(unknown));
    assert!(is_meta_invalid(&e));
    let (line, column) = position_of(&e);
    assert_eq!(line, Some(4));
    assert!(column.is_some_and(|c| c >= 1));
    // A prefix declared only on a sibling is not in scope.
    let sibling = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id xmlns:a="urn:exemple:a">a:ned-un</supported-ned-id>
<supported-ned-id>a:ned-deux</supported-ned-id>
</ncs-package>"#;
    let e2 = error(read(sibling));
    assert!(is_meta_invalid(&e2));
    assert_eq!(position_of(&e2).0, Some(5));
}

// exigence: NSO-PKG-COMPOSANT-02, NSO-PKG-COMPOSANT-03
#[test]
fn meta_components_generic_java_cli_read() {
    let xml = base(
        r#"<component><name>ned-cli</name><ned><cli><ned-id xmlns:c="urn:exemple:cli">c:ned-cli</ned-id><java-class-name>com.exemple.NedCli</java-class-name></cli><device><vendor>Acme</vendor></device></ned></component>
<component><name>ned-gen</name><ned><generic><ned-id xmlns:g="urn:exemple:gen">g:ned-gen</ned-id><java-class-name>com.exemple.NedGen</java-class-name><management-protocol>ssh</management-protocol></generic></ned></component>
<component><name>ned-snmp</name><ned><snmp><ned-id xmlns:s="urn:exemple:snmp">s:ned-snmp</ned-id></snmp></ned></component>
<component><name>rappels</name><callback><java-class-name>com.exemple.A</java-class-name><java-class-name>com.exemple.B</java-class-name></callback></component>
<component><name>appli-java</name><application><java-class-name>com.exemple.App</java-class-name></application></component>"#,
    );
    let m = ok(read(&xml));
    let kinds: Vec<&ComponentKind> = m.components.iter().map(|c| &c.kind).collect();
    assert_eq!(kinds.len(), 5);
    assert_eq!(
        kinds[0],
        &ComponentKind::Ned(DefinitionNed {
            kind: NedKind::Cli,
            ned_id: Some(NedIdentity::new("urn:exemple:cli", "ned-cli")),
            provider: Some("Acme".to_owned()),
            java_class: Some("com.exemple.NedCli".to_owned()),
        })
    );
    assert_eq!(
        kinds[1],
        &ComponentKind::Ned(DefinitionNed {
            kind: NedKind::Generic,
            ned_id: Some(NedIdentity::new("urn:exemple:gen", "ned-gen")),
            provider: None,
            java_class: Some("com.exemple.NedGen".to_owned()),
        })
    );
    assert_eq!(
        kinds[2],
        &ComponentKind::Ned(DefinitionNed {
            kind: NedKind::Snmp,
            ned_id: Some(NedIdentity::new("urn:exemple:snmp", "ned-snmp")),
            provider: None,
            java_class: None,
        })
    );
    assert_eq!(
        kinds[3],
        &ComponentKind::Callback(DefinitionCallback {
            classes_java: vec!["com.exemple.A".to_owned(), "com.exemple.B".to_owned()],
        })
    );
    assert_eq!(
        kinds[4],
        &ComponentKind::Application(DefinitionApplication {
            language: ApplicationLanguage::Java,
            class_name: "com.exemple.App".to_owned(),
            startup_phase: None,
        })
    );
    let labels: Vec<&str> = kinds.iter().map(|g| g.label()).collect();
    assert_eq!(
        labels,
        vec![
            "ned-cli",
            "ned-generique",
            "ned-snmp",
            "callback-java",
            "application-java"
        ]
    );
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_components_duplicate_names() {
    let xml = base(
        "<component><name>doublon-x</name><callback><java-class-name>a.B</java-class-name></callback></component><component><name>doublon-x</name><application><python-class-name>m.C</python-class-name></application></component>",
    );
    let e = error(read(&xml));
    match &e {
        CompatError::MetaInvalid {
            element, reason, ..
        } => {
            // The faulty component is named, in the element or in the reason.
            assert!(
                element.as_deref() == Some("doublon-x") || reason.contains("doublon-x"),
                "neither the element {element:?} nor the reason {reason:?} names the component"
            );
        }
        other => panic!("MetaInvalide expected, got {other:?}"),
    }
    // Two components with different names: accepted.
    let ok_xml = base(
        "<component><name>un</name><callback><java-class-name>a.B</java-class-name></callback></component><component><name>deux</name><callback><java-class-name>a.B</java-class-name></callback></component>",
    );
    assert_eq!(ok(read(&ok_xml)).components.len(), 2);
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_component_without_type() {
    let e = error(read(&base("<component><name>vide</name></component>")));
    assert!(is_meta_invalid(&e));
    assert!(position_of(&e).0.is_some());
    // No component at all: allowed (zero components).
    assert!(ok(read(&base(""))).components.is_empty());
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_component_two_types() {
    let e = error(read(&with_component(
        "<ned><netconf/></ned><callback><java-class-name>a.B</java-class-name></callback>",
    )));
    assert!(is_meta_invalid(&e));
    // Component name outside the alphabet or too long: rejected, the element is named.
    let bad = base(
        "<component><name>a b</name><callback><java-class-name>a.B</java-class-name></callback></component>",
    );
    let e2 = error(read(&bad));
    assert!(is_meta_invalid(&e2));
    let long = base(&format!(
        "<component><name>{}</name><callback><java-class-name>a.B</java-class-name></callback></component>",
        "n".repeat(129)
    ));
    assert!(is_meta_invalid(&error(read(&long))));
}

// ---------------------------------------------------------------------------------------------
// Reading: expressions of `supported-ned-id-match`
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04
#[test]
fn meta_ned_id_match_valid_regex() {
    // (expression, namespace, name, expected match); the match is done on the
    // whole `space-de-names:name` text.
    let case: [(&str, &str, &str, bool); 28] = [
        ("urn:x:a-.*", "urn:x", "a-bc", true),
        ("urn:x:a-.*", "urn:x", "b-bc", false),
        ("urn:x:a-.*", "urn:y", "a-bc", false),
        ("^urn:x:ned$", "urn:x", "ned", true),
        ("^urn:x:ned$", "urn:x", "ned2", false),
        ("urn:x:ned", "urn:x", "ned", true),
        ("urn:x:ned", "urn:x", "ned2", false),
        ("urn:x:ned", "urn:xx", "ned", false),
        ("ned", "urn:x", "ned", false),
        ("urn:x:(un|deux)", "urn:x", "un", true),
        ("urn:x:(un|deux)", "urn:x", "deux", true),
        ("urn:x:(un|deux)", "urn:x", "trois", false),
        ("urn:x:(un|deux)", "urn:x", "un-suite", false),
        ("urn:x:v[0-9]*", "urn:x", "v", true),
        ("urn:x:v[0-9]*", "urn:x", "v12", true),
        ("urn:x:v[0-9]*", "urn:x", "vx", false),
        ("urn:x:ab?", "urn:x", "a", true),
        ("urn:x:ab?", "urn:x", "ab", true),
        ("urn:x:ab?", "urn:x", "abb", false),
        ("urn:x:[a-c]+", "urn:x", "abc", true),
        ("urn:x:[a-c]+", "urn:x", "abd", false),
        ("urn:x:[a-c]+", "urn:x", "", false),
        ("urn:x:v1.0", "urn:x", "v1.0", true),
        ("urn:x:v1.0", "urn:x", "v1x0", true),
        ("urn:x:v1.0", "urn:x", "v10", false),
        ("urn:x:a+", "urn:x", "aaaa", true),
        ("urn:x:(a|b)+c", "urn:x", "abbac", true),
        ("urn:x:(a|b)+c", "urn:x", "abbad", false),
    ];
    for (expr, space, name, expected) in case {
        let m = ok(read_expression(expr));
        // The expression is kept as written.
        assert_eq!(m.ned_id_expressions, vec![expr.to_owned()], "{expr}");
        let id = NedIdentity::new(space, name);
        assert_eq!(m.supported_ned_id(&id), expected, "{expr} against {id}");
    }
}

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04
#[test]
fn meta_supported_ned_id_list_and_expression() {
    let m = ok(read(&base(
        r#"<supported-ned-id xmlns:r="urn:exemple:ned">r:ned-liste</supported-ned-id><supported-ned-id-match>urn:autre:ned-[0-9]+</supported-ned-id-match>"#,
    )));
    // Listed explicitly.
    assert!(m.supported_ned_id(&NedIdentity::new("urn:exemple:ned", "ned-liste")));
    // Same name, other namespace: no.
    assert!(!m.supported_ned_id(&NedIdentity::new("urn:autre", "ned-liste")));
    // By expression.
    assert!(m.supported_ned_id(&NedIdentity::new("urn:autre", "ned-12")));
    assert!(!m.supported_ned_id(&NedIdentity::new("urn:autre", "ned-x")));
    // Package with nothing: supports no NED.
    let empty = ok(read(&base("")));
    assert!(!empty.supported_ned_id(&NedIdentity::new("urn:exemple:ned", "ned-liste")));
}

// exigence: NSO-PKG-META-06
#[test]
fn meta_ned_id_match_invalid_regex() {
    for bad_value in ["(", ")", "a)", "(a", "[abc", "[]", "*a", "+", "?a", "a|(b"] {
        let e = error(read_expression(bad_value));
        assert_eq!(
            element_of(&e),
            Some("supported-ned-id-match"),
            "expression {bad_value:?}"
        );
    }
    // Empty element value: also rejected, without panic.
    let e = error(read(&base(
        "<supported-ned-id-match></supported-ned-id-match>",
    )));
    assert!(is_meta_invalid(&e));
}

// exigence: NSO-PKG-META-06, BRIEF-TEST-7
#[test]
fn meta_ned_id_match_dialect_bounds() {
    // Length: 256 bytes accepted, 257 rejected; 10 000 too.
    assert!(read_expression(&"a".repeat(256)).is_ok());
    for n in [257usize, 10_000] {
        let e = error(read_expression(&"a".repeat(n)));
        assert_eq!(element_of(&e), Some("supported-ned-id-match"), "{n} octets");
    }
    // Group depth: 16 levels accepted, 17 rejected.
    let groups = |n: usize| format!("{}a{}", "(".repeat(n), ")".repeat(n));
    assert!(read_expression(&groups(16)).is_ok());
    let e = error(read_expression(&groups(17)));
    assert_eq!(element_of(&e), Some("supported-ned-id-match"));
    // Number of expressions per package: 64 accepted, 65 rejected.
    let several = |n: usize| {
        let body: String = (0..n)
            .map(|i| format!("<supported-ned-id-match>urn:x:ned-{i}</supported-ned-id-match>"))
            .collect();
        read(&base(&body))
    };
    assert_eq!(ok(several(64)).ned_id_expressions.len(), 64);
    let e = error(several(65));
    assert_eq!(element_of(&e), Some("supported-ned-id-match"));
    // `supported-ned-id`: 1 024 accepted, 1 025 rejected.
    let lists = |n: usize| {
        let body: String = (0..n)
            .map(|i| format!(r#"<supported-ned-id xmlns:p="urn:x">p:ned-{i}</supported-ned-id>"#))
            .collect();
        read(&base(&body))
    };
    assert_eq!(ok(lists(1024)).ned_id_supported.len(), 1024);
    assert!(is_meta_invalid(&error(lists(1025))));
}

// exigence: NSO-PKG-META-06, BRIEF-TEST-7
#[test]
fn meta_ned_id_match_linear_time() {
    // Classic catastrophic-backtracking pattern; matching must stay linear.
    let m = ok(read_expression("urn:x:(a+)+b"));
    let name = format!("{}c", "a".repeat(200));
    let departure = Instant::now();
    let supported = m.supported_ned_id(&NedIdentity::new("urn:x", &name));
    assert!(!supported);
    assert!(
        departure.elapsed() < MARGIN,
        "matching too slow : {:?}",
        departure.elapsed()
    );
    let m2 = ok(read_expression("urn:x:(a*)*(a|aa)*b"));
    let departure = Instant::now();
    let supporte2 = m2.supported_ned_id(&NedIdentity::new("urn:x", &name));
    assert!(!supporte2);
    assert!(departure.elapsed() < MARGIN);
}

// ---------------------------------------------------------------------------------------------
// Reading: order, absences, unknown elements
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-01
#[test]
fn meta_element_order_refused() {
    // The project enforces the package metadata model order.
    let e = error(read(&root(
        "<package-version>1.0</package-version><name>mon-paquet</name>",
    )));
    match &e {
        CompatError::OutOfOrderItem {
            file,
            element,
            expected_after,
        } => {
            assert_eq!(file, Path::new(ORIGIN));
            assert!(
                element == "name" || (element == "package-version" && expected_after == "name"),
                "element {element:?}, expected after {expected_after:?}"
            );
        }
        other => panic!("ElementHorsOrdre expected, got {other:?}"),
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_order_other_cases() {
    // (permuted elements, first write, second write)
    let case: [(&str, &str, &str); 4] = [
        (
            "<description>d</description><display-name>n</display-name>",
            "description",
            "display-name",
        ),
        (
            "<directory>./d</directory><python-package/>",
            "directory",
            "python-package",
        ),
        (
            "<ncs-max-version>6.1</ncs-max-version><ncs-min-version>5.7</ncs-min-version>",
            "ncs-max-version",
            "ncs-min-version",
        ),
        (
            "<component><name>c</name><callback><java-class-name>a.B</java-class-name></callback></component><required-package><name>outils</name></required-package>",
            "component",
            "required-package",
        ),
    ];
    for (extra, first, second) in case {
        let e = error(read(&base(extra)));
        let Some((element, _)) = out_of_order_of(&e) else {
            panic!("ElementHorsOrdre expected for {extra}, got {e:?}");
        };
        assert!(
            element == first || element == second,
            "element {element:?} for {extra}"
        );
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_name_or_version_absent() {
    let without_name = error(read(&root("<package-version>1.0</package-version>")));
    match &without_name {
        CompatError::MetaInvalid {
            file,
            line,
            column,
            element,
            ..
        } => {
            assert_eq!(file, Path::new(ORIGIN));
            assert!(line.is_some() && column.is_some());
            assert_eq!(element.as_deref(), Some("name"));
        }
        other => panic!("MetaInvalide expected, got {other:?}"),
    }
    let without_version = error(read(&root("<name>mon-paquet</name>")));
    match &without_version {
        CompatError::MetaInvalid {
            file,
            line,
            column,
            element,
            ..
        } => {
            assert_eq!(file, Path::new(ORIGIN));
            assert!(line.is_some() && column.is_some());
            assert_eq!(element.as_deref(), Some("package-version"));
        }
        other => panic!("MetaInvalide expected, got {other:?}"),
    }
    // Empty root: the first missing is `name`.
    let empty = error(read(&root("")));
    assert_eq!(element_of(&empty), Some("name"));
    // Badly written version: also rejected.
    let bad_value = error(read(&root(
        "<name>mon-paquet</name><package-version>1..0</package-version>",
    )));
    assert!(is_meta_invalid(&bad_value));
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_unknown_element_or_bad_namespace() {
    // Element unknown to the model.
    let e = error(read(&base("<inconnu>x</inconnu>")));
    assert_eq!(element_of(&e), Some("inconnu"));
    // Root in another namespace.
    let other_ns = r#"<ncs-package xmlns="urn:exemple:autre"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>"#;
    let e2 = error(read(other_ns));
    assert_eq!(element_of(&e2), Some("ncs-package"));
    // Root other than `ncs-package`.
    let other_root = format!(
        r#"<package xmlns="{META_NAMESPACE}"><name>mon-paquet</name><package-version>1.0</package-version></package>"#
    );
    let e3 = error(read(&other_root));
    assert_eq!(element_of(&e3), Some("package"));
    // An unknown element in a component is also rejected.
    let e4 = error(read(&with_component(
        "<callback><java-class-name>a.B</java-class-name><surprise/></callback>",
    )));
    assert!(is_meta_invalid(&e4));
}

// ---------------------------------------------------------------------------------------------
// Names of package, directory, archive
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn meta_invalid_package_name() {
    let long = "a".repeat(300);
    let bad = ["", &long];
    for name in bad {
        let e = error(validate_package_name(name));
        assert!(
            matches!(e, CompatError::InvalidPackageName { .. }),
            "name {name:?}: {e:?}"
        );
    }
    // NSO names outside its documented alphabet are accepted with a warning.
    for good in [
        "abc",
        "a-b_c",
        "a1",
        "Mon_Paquet-v",
        "p-a1",
        "a.b",
        "x-1y",
        "a b",
    ] {
        assert!(validate_package_name(good).is_ok(), "name {good:?}");
    }
    // Maximum length: 128 accepted, 129 rejected.
    assert!(validate_package_name(&"a".repeat(128)).is_ok());
    assert!(validate_package_name(&"a".repeat(129)).is_err());
    // Same rule when reading the file.
    let meta = ok(read(&root(
        "<name>a.b</name><package-version>1.0</package-version>",
    )));
    assert_eq!(meta.name, "a.b");
    let e = error(read(&root(&format!(
        "<name>{long}</name><package-version>1.0</package-version>"
    ))));
    assert!(matches!(e, CompatError::InvalidPackageName { .. }));
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn meta_different_directory_name() {
    let bench = Bench::new("repertoire-different");
    let folder = bench.package(
        "mon-paquet",
        &root("<name>autre-nom</name><package-version>1.0</package-version>"),
    );
    let mismatched = ok(read_package_directory(&folder));
    assert_eq!(mismatched.name, "autre-nom");
    // Control: same file in the folder bearing the package name.
    let good = bench.package(
        "autre-nom",
        &root("<name>autre-nom</name><package-version>1.0</package-version>"),
    );
    let m = ok(read_package_directory(&good));
    assert_eq!(m.name, "autre-nom");
    assert_eq!(m.version, v("1.0"));
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn meta_directory_without_file() {
    let bench = Bench::new("sans-fichier");
    // Folder without `package-meta-data.xml`.
    let empty = bench.path("vide");
    ok(fs::create_dir_all(&empty));
    let e = error(read_package_directory(&empty));
    assert!(
        matches!(&e, CompatError::Io { path, .. } if path.starts_with(&empty)),
        "got {e:?}"
    );
    // Path that is not a folder.
    let file = bench.write("fichier-simple", "texte");
    let e = error(read_package_directory(&file));
    assert_eq!(e, CompatError::MissingPackage { folder: file });
    // Path that does not exist.
    let absent = bench.path("absent");
    let e = error(read_package_directory(&absent));
    assert!(
        matches!(
            &e,
            CompatError::MissingPackage { .. } | CompatError::Io { .. }
        ),
        "got {e:?}"
    );
    // Unreadable file (permissions removed): I/O error that names the folder.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let folder = bench.package("mon-paquet", &base(""));
        let meta = folder.join("package-meta-data.xml");
        ok(fs::set_permissions(
            &meta,
            fs::Permissions::from_mode(0o000),
        ));
        // A privileged user can still read: the check does not apply then.
        if fs::read(&meta).is_err() {
            let e = error(read_package_directory(&folder));
            assert!(
                matches!(&e, CompatError::Io { path, .. } if path.starts_with(&folder)),
                "got {e:?}"
            );
        }
        ok(fs::set_permissions(
            &meta,
            fs::Permissions::from_mode(0o644),
        ));
    }
}

// exigence: NSO-PKG-STRUCTURE-02, BRIEF-TEST-7
#[cfg(unix)]
#[test]
fn meta_non_ordinary_file_link_and_pipe() {
    let bench = Bench::new("non-ordinaire");
    // Symbolic link to a valid file outside the package folder.
    let valid = bench.write("ailleurs/meta.xml", base(""));
    let folder = bench.path("mon-paquet");
    ok(fs::create_dir_all(&folder));
    ok(std::os::unix::fs::symlink(
        &valid,
        folder.join("package-meta-data.xml"),
    ));
    let e = error(read_package_directory(&folder));
    assert!(
        matches!(&e, CompatError::NonOrdinaryFile { file } if file.ends_with("package-meta-data.xml")),
        "link: got {e:?}"
    );
    // Link to a system file.
    let dossier2 = bench.path("mon-paquet-2");
    ok(fs::create_dir_all(&dossier2));
    ok(std::os::unix::fs::symlink(
        "/etc/hostname",
        dossier2.join("package-meta-data.xml"),
    ));
    let e = error(read_package_directory(&dossier2));
    assert!(matches!(e, CompatError::NonOrdinaryFile { .. }));
    // A folder bearing the name of the metadata file.
    let dossier3 = bench.path("mon-paquet-3");
    ok(fs::create_dir_all(dossier3.join("package-meta-data.xml")));
    let e = error(read_package_directory(&dossier3));
    assert!(matches!(e, CompatError::NonOrdinaryFile { .. }));
    // Named pipe: rejected without blocking on open.
    let dossier4 = bench.path("mon-paquet-4");
    ok(fs::create_dir_all(&dossier4));
    let pipe = dossier4.join("package-meta-data.xml");
    let status = ok(std::process::Command::new("mkfifo").arg(&pipe).status());
    assert!(status.success());
    let d4 = dossier4.clone();
    let outcome = with_timeout(move || read_package_directory(&d4));
    let Some(outcome) = outcome else {
        panic!("reading a named pipe blocked");
    };
    let e = error(outcome);
    assert!(matches!(e, CompatError::NonOrdinaryFile { .. }));
}

// exigence: NSO-PKG-STRUCTURE-02, BRIEF-TEST-7
#[test]
fn meta_directory_size_limited() {
    let bench = Bench::new("taille-repertoire");
    let mut bytes = base("").into_bytes();
    bytes.resize(META_SIZE_MAX + 1, b' ');
    let bulk = bench.package("mon-paquet", "");
    ok(fs::write(bulk.join("package-meta-data.xml"), &bytes));
    let departure = Instant::now();
    let e = error(read_package_directory(&bulk));
    assert!(matches!(e, CompatError::LimitExceeded { .. }), "{e:?}");
    assert!(departure.elapsed() < MARGIN);
    // Exactly at the bound: read normally.
    bytes.truncate(META_SIZE_MAX);
    let just = bench.package("juste-limite", "");
    ok(fs::write(just.join("package-meta-data.xml"), &bytes));
    // A metadata name independent of the directory remains readable at the exact size limit.
    let meta = ok(read_package_directory(&just));
    assert_eq!(meta.name, "mon-paquet");
}

// ---------------------------------------------------------------------------------------------
// Versions and archive names
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-VERSION-01, NSO-PKG-STRUCTURE-05
#[test]
fn meta_versions_numeric_comparison() {
    for correct in ["1.0", "6.1.21", "5.3.2.1", "7", "0.0.1"] {
        assert!(Version::parse(correct).is_ok(), "version {correct:?}");
    }
    for bad_value in [
        "1..0", "a.b", "1.0-x", "", ".1", "1.", "1.0 ", " 1.0", "-1", "1,0", "1.0\n",
    ] {
        let e = error(Version::parse(bad_value));
        assert_eq!(
            e,
            CompatError::InvalidVersion {
                version: bad_value.to_owned()
            },
            "version {bad_value:?}"
        );
        let c = error(compare_versions(bad_value, "1.0"));
        assert!(matches!(c, CompatError::InvalidVersion { .. }));
        let c2 = error(compare_versions("1.0", bad_value));
        assert!(matches!(c2, CompatError::InvalidVersion { .. }));
    }
    // Numeric comparison field by field, never as text.
    assert_eq!(compare_versions("6.10", "6.9"), Ok(Ordering::Greater));
    assert_eq!(compare_versions("6.9", "6.10"), Ok(Ordering::Less));
    assert_eq!(compare_versions("1.0", "1.0.0"), Ok(Ordering::Equal));
    assert_eq!(compare_versions("1.0.0", "1.0"), Ok(Ordering::Equal));
    assert_eq!(compare_versions("5.3.2.1", "5.3.2"), Ok(Ordering::Greater));
    assert_eq!(compare_versions("5.3.2", "5.3.2.1"), Ok(Ordering::Less));
    assert_eq!(compare_versions("2", "10"), Ok(Ordering::Less));
    assert_eq!(compare_versions("6.1.21", "6.1.21"), Ok(Ordering::Equal));
    assert_eq!(compare_versions("6.01", "6.1"), Ok(Ordering::Equal));
    // `Ord` of `Version` follows the same rule.
    assert!(v("6.10") > v("6.9"));
    assert!(v("5.3.2.1") > v("5.3.2"));
}

// exigence: NSO-PKG-VERSION-01, NSO-PKG-STRUCTURE-05
#[test]
fn meta_version_bounds_and_write() {
    // Original written form kept; numeric equality and hashing.
    let a = v("1.0.0");
    assert_eq!(a.text(), "1.0.0");
    assert_eq!(a.to_string(), "1.0.0");
    assert_eq!(a.numbers(), &[1u64][..]);
    assert_eq!(v("6.1.21").numbers(), &[6u64, 1, 21][..]);
    let mut set = HashSet::new();
    set.insert(v("1.0"));
    assert!(set.contains(&v("1.0.0")));
    assert!(!set.contains(&v("1.0.1")));
    // 32 fields at most; number too large for a `u64` rejected.
    let fields = |n: usize| vec!["1"; n].join(".");
    assert!(Version::parse(&fields(32)).is_ok());
    assert!(matches!(
        Version::parse(&fields(33)),
        Err(CompatError::InvalidVersion { .. })
    ));
    assert!(Version::parse("18446744073709551615").is_ok());
    assert!(matches!(
        Version::parse("18446744073709551616"),
        Err(CompatError::InvalidVersion { .. })
    ));
    assert!(matches!(
        Version::parse("99999999999999999999999999999999"),
        Err(CompatError::InvalidVersion { .. })
    ));
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-VERSION-04
#[test]
fn meta_archive_name_two_models() {
    let n = ok(parse_archive_name("ncs-1.0-mon-paquet-1.2.tar.gz"));
    assert_eq!(n.version_ncs, Some(v("1.0")));
    assert_eq!(n.name, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.version.text(), "1.2");
    assert_eq!(n.compression, CompressionArchive::Gzip);

    let n = ok(parse_archive_name("mon-paquet-1.2.tgz"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.name, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.compression, CompressionArchive::Gzip);

    let n = ok(parse_archive_name("mon-paquet-1.2.tar"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.name, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.compression, CompressionArchive::NoneEntry);

    // The name may contain hyphens followed by letters, and digits elsewhere than right after a hyphen.
    let n = ok(parse_archive_name("ncs-1.0-mon-super-paquet-2.0.1.tar.gz"));
    assert_eq!(n.version_ncs, Some(v("1.0")));
    assert_eq!(n.name, "mon-super-paquet");
    assert_eq!(n.version, v("2.0.1"));
    let n = ok(parse_archive_name("mon_paquet2-10.4.tar.gz"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.name, "mon_paquet2");
    assert_eq!(n.version, v("10.4"));
    // `ncs-` followed by letters is part of the name, not a version prefix.
    let n = ok(parse_archive_name("ncs-correctifs-1.0.tar"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.name, "ncs-correctifs");
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-STRUCTURE-05
#[test]
fn meta_archive_name_invalid() {
    // Unknown extension, name without version, missing extension, badly written version: invalid archive.
    for name in [
        "paquet.zip",
        "paquet.tar",
        "paquet-1.0",
        "mon-paquet.tar.gz",
        "mon-paquet-1..0.tar",
        "mon-paquet-a.b.tgz",
        "",
    ] {
        let e = error(parse_archive_name(name));
        assert!(
            matches!(&e, CompatError::InvalidArchive { file, .. } if file == Path::new(name)),
            "name {name:?}: {e:?}"
        );
    }
    // Dots and other alphabet characters are valid; unsupported characters are accepted with a warning.
    assert_eq!(ok(parse_archive_name("a.b-1.0.tar")).name, "a.b");
    assert_eq!(ok(parse_archive_name("x_2-1.0.tar")).name, "x_2");
    assert_eq!(ok(parse_archive_name("odd+name-1.0.tar")).name, "odd+name");
    let long_name = format!("{}-1.0.tar", "a".repeat(129));
    assert!(matches!(
        error(parse_archive_name(&long_name)),
        CompatError::InvalidPackageName { .. }
    ));
    // Missing names or versions remain invalid archive names.
    for name in [".tar", ".tar.gz", "-.tar"] {
        let e = error(parse_archive_name(name));
        assert!(
            matches!(
                e,
                CompatError::InvalidPackageName { .. } | CompatError::InvalidArchive { .. }
            ),
            "name {name:?}"
        );
    }
    // Huge or odd inputs: an error, without panic.
    let huge = format!("{}-1.0.tar", "a".repeat(100_000));
    assert!(parse_archive_name(&huge).is_err());
    let digits = format!("p-{}.tar", "9".repeat(100_000));
    assert!(parse_archive_name(&digits).is_err());
}

// ---------------------------------------------------------------------------------------------
// Required packages and NSO bounds
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-07, NSO-PKG-VERSION-02
#[test]
fn meta_required_package_bounds() {
    let m = ok(read(&base(
        "<required-package><name>seule-min</name><min-version>1.2</min-version></required-package>\
         <required-package><name>seule-max</name><max-version>3.4</max-version></required-package>\
         <required-package><name>les-deux</name><min-version>1.0</min-version><max-version>2.0</max-version></required-package>\
         <required-package><name>aucune</name></required-package>",
    )));
    assert_eq!(
        m.required_packages,
        vec![
            RequiredPackage {
                name: "seule-min".to_owned(),
                version_min: Some(v("1.2")),
                version_max: None,
            },
            RequiredPackage {
                name: "seule-max".to_owned(),
                version_min: None,
                version_max: Some(v("3.4")),
            },
            RequiredPackage {
                name: "les-deux".to_owned(),
                version_min: Some(v("1.0")),
                version_max: Some(v("2.0")),
            },
            RequiredPackage {
                name: "aucune".to_owned(),
                version_min: None,
                version_max: None,
            },
        ]
    );
    // The bound keeps its original written form.
    assert_eq!(
        m.required_packages[2]
            .version_max
            .as_ref()
            .map(Version::text),
        Some("2.0")
    );
    // Badly written bounds.
    for bad_value in [
        "<min-version>1..0</min-version>",
        "<max-version>a.b</max-version>",
        "<min-version></min-version>",
    ] {
        let e = error(read(&base(&format!(
            "<required-package><name>outils</name>{bad_value}</required-package>"
        ))));
        assert!(is_meta_invalid(&e), "bound {bad_value}");
        assert!(position_of(&e).0.is_some());
    }
}

// exigence: NSO-PKG-VERSION-01
#[test]
fn meta_ncs_min_max_lists() {
    // File order is kept, even when not ascending; `6.10` before `6.9`.
    let m = ok(read(&base(
        "<ncs-min-version>6.10</ncs-min-version><ncs-min-version>5.7</ncs-min-version><ncs-min-version>6.9</ncs-min-version>\
         <ncs-max-version>6.1.21</ncs-max-version>",
    )));
    assert_eq!(texts(&m.ncs_min_version), vec!["6.10", "5.7", "6.9"]);
    assert_eq!(texts(&m.ncs_max_version), vec!["6.1.21"]);
    // Several `ncs-max-version`: read in order too.
    let m2 = ok(read(&base(
        "<ncs-max-version>6.4</ncs-max-version><ncs-max-version>7.0</ncs-max-version>",
    )));
    assert_eq!(texts(&m2.ncs_max_version), vec!["6.4", "7.0"]);
    assert!(m2.ncs_min_version.is_empty());
    // Invalid values rejected.
    for bad in [
        "<ncs-min-version>6.x</ncs-min-version>",
        "<ncs-max-version></ncs-max-version>",
        "<ncs-min-version>6..1</ncs-min-version>",
    ] {
        let e = error(read(&base(bad)));
        assert!(is_meta_invalid(&e), "value {bad}");
    }
}

// ---------------------------------------------------------------------------------------------
// Hostile input
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-7
#[test]
fn meta_dtd_and_entities_refused() {
    let bench = Bench::new("entites");
    let secret = format!("SECRET-WP610T-{}", std::process::id());
    let secret_file = bench.write("secret.txt", &secret);
    let body = "<name>mon-paquet</name><package-version>1.0</package-version><description>&xxe;</description>";

    // Internal entity.
    let internal = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe "contenu">]><ncs-package xmlns="{META_NAMESPACE}">{body}</ncs-package>"#
    );
    let e = error(read(&internal));
    assert!(is_meta_invalid(&e));

    // DOCTYPE without internal subset: also rejected.
    let simple = format!(
        r#"<!DOCTYPE ncs-package><ncs-package xmlns="{META_NAMESPACE}"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>"#
    );
    assert!(is_meta_invalid(&error(read(&simple))));

    // External entity pointing to a real file: never read.
    let external = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe SYSTEM "file://{}">]><ncs-package xmlns="{META_NAMESPACE}">{body}</ncs-package>"#,
        secret_file.display()
    );
    let outcome = read(&external);
    assert!(matches!(&outcome, Err(CompatError::MetaInvalid { .. })));
    assert!(!format!("{outcome:?}").contains(&secret));
    // Same with the classic system file.
    let passwd = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe SYSTEM "/etc/passwd">]><ncs-package xmlns="{META_NAMESPACE}">{body}</ncs-package>"#
    );
    let outcome = read(&passwd);
    assert!(matches!(&outcome, Err(CompatError::MetaInvalid { .. })));
    assert!(!format!("{outcome:?}").contains("root:"));

    // Nested entities ("bomb"): rejected quickly, without expanding.
    let bomb = format!(
        r#"<!DOCTYPE ncs-package [
<!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">
<!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">
<!ENTITY xxe "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;">
]><ncs-package xmlns="{META_NAMESPACE}">{body}</ncs-package>"#
    );
    let departure = Instant::now();
    let e = error(read(&bomb));
    assert!(is_meta_invalid(&e));
    assert!(departure.elapsed() < MARGIN);

    // Non-predefined entity, without DOCTYPE: rejected.
    let nbsp = base("<description>a&nbsp;b</description>");
    assert!(is_meta_invalid(&error(read(&nbsp))));

    // The five predefined entities remain allowed.
    let m = ok(read(&base(
        "<description>a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos;</description>",
    )));
    assert_eq!(m.description.as_deref(), Some("a & b <c> \"d\" 'e'"));
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_size_and_depth_limited() {
    let filled = |n: usize| {
        let mut o = base("").into_bytes();
        o.resize(n, b' ');
        o
    };
    // At the bound: accepted. One byte more: limit exceeded, quickly.
    let just = filled(META_SIZE_MAX);
    assert_eq!(just.len(), META_SIZE_MAX);
    assert!(read_meta(&just, Path::new(ORIGIN)).is_ok());
    let too_much = filled(META_SIZE_MAX + 1);
    let departure = Instant::now();
    let e = error(read_meta(&too_much, Path::new(ORIGIN)));
    assert!(departure.elapsed() < MARGIN);
    match &e {
        CompatError::LimitExceeded {
            file,
            limit,
            maximum,
        } => {
            assert_eq!(file, Path::new(ORIGIN));
            assert_eq!(limit, "taille-meta");
            assert_eq!(*maximum, META_SIZE_MAX as u64);
        }
        other => panic!("LimiteDepassee expected, got {other:?}"),
    }
    // Size is checked before content: even for unreadable content.
    let unreadable = vec![0xFFu8; META_SIZE_MAX + 1];
    let e = error(read_meta(&unreadable, Path::new(ORIGIN)));
    assert!(matches!(e, CompatError::LimitExceeded { .. }), "{e:?}");

    // Depth: n nested elements, root included.
    let deep = |n: usize| {
        format!(
            r#"<ncs-package xmlns="{META_NAMESPACE}"><name>mon-paquet</name><package-version>1.0</package-version>{}{}</ncs-package>"#,
            "<d>".repeat(n - 1),
            "</d>".repeat(n - 1)
        )
    };
    // Exactly at the bound: not an exceeded limit (the element `d` is unknown, that is something else).
    let r = read(&deep(META_MAX_DEPTH));
    assert!(
        !matches!(r, Err(CompatError::LimitExceeded { .. })),
        "{r:?}"
    );
    for n in [META_MAX_DEPTH + 1, 100_000] {
        let departure = Instant::now();
        let e = error(read(&deep(n)));
        assert!(departure.elapsed() < MARGIN, "depth {n}");
        match &e {
            CompatError::LimitExceeded { limit, maximum, .. } => {
                assert_eq!(limit, "profondeur-meta");
                assert_eq!(*maximum, META_MAX_DEPTH as u64);
            }
            other => panic!("LimiteDepassee expected for {n}, got {other:?}"),
        }
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_encoding_and_invalid_bytes() {
    let valid = base("");
    let enc16 = |bom: &[u8], little_endian: bool| {
        let mut o = bom.to_vec();
        for u in valid.encode_utf16() {
            let b = if little_endian {
                u.to_le_bytes()
            } else {
                u.to_be_bytes()
            };
            o.extend_from_slice(&b);
        }
        o
    };
    let read_bytes = |o: &[u8]| read_meta(o, Path::new(ORIGIN));

    // UTF-16, with byte order mark, in both directions.
    let e = error(read_bytes(&enc16(&[0xFF, 0xFE], true)));
    assert!(is_meta_invalid(&e));
    let e = error(read_bytes(&enc16(&[0xFE, 0xFF], false)));
    assert!(is_meta_invalid(&e));
    // Bytes that are not UTF-8.
    let mut bad = b"<ncs-package xmlns=\"".to_vec();
    bad.extend_from_slice(META_NAMESPACE.as_bytes());
    bad.extend_from_slice(b"\"><name>mon-paquet</name><package-version>1.0</package-version><description>\xFF\xFE\xC0\x80</description></ncs-package>");
    let e = error(read_bytes(&bad));
    assert!(is_meta_invalid(&e));
    // Null character.
    let e = error(read(&base("<description>a\0b</description>")));
    assert!(is_meta_invalid(&e));
    // Truncated file: in the middle of content, in the middle of a tag, before the closing.
    let cuts = [
        valid.len() - 5,
        valid.len() / 2,
        "<ncs-package xmlns=\"".len(),
        1,
    ];
    for cut in cuts {
        let e = error(read_bytes(&valid.as_bytes()[..cut]));
        assert!(is_meta_invalid(&e), "cut at {cut}");
    }
    // Empty file or one made of spaces.
    assert!(is_meta_invalid(&error(read_bytes(b""))));
    assert!(is_meta_invalid(&error(read_bytes(b"   \n\t "))));
    // Badly closed tags and arbitrary text.
    for text in [
        "not xml",
        "<ncs-package></name>",
        "<<<>>>",
        "<ncs-package xmlns=\"x\" xmlns=\"y\"/>",
    ] {
        let e = error(read_bytes(text.as_bytes()));
        assert!(is_meta_invalid(&e), "text {text:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Purity and properties
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-1
#[test]
fn meta_pure_deterministic_read() {
    let a = ok(read(COMPLETE));
    let b = ok(read(COMPLETE));
    assert_eq!(a, b);
    // The original name does not change the content read.
    let c = ok(read_meta(COMPLETE.as_bytes(), Path::new("ailleurs/x.xml")));
    assert_eq!(a, c);
    // Errors are also the same from one read to the next.
    let bad = base("<inconnu/>");
    assert_eq!(error(read(&bad)), error(read(&bad)));
    // Reading a folder: same result twice, and the folder is not modified.
    let bench = Bench::new("pure");
    let folder = bench.package("mon-paquet", COMPLETE);
    let prior = ok(fs::read(folder.join("package-meta-data.xml")));
    let l1 = ok(read_package_directory(&folder));
    let l2 = ok(read_package_directory(&folder));
    assert_eq!(l1, l2);
    assert_eq!(l1, a);
    let after = ok(fs::read(folder.join("package-meta-data.xml")));
    assert_eq!(prior, after);
    let names: Vec<_> = ok(fs::read_dir(&folder))
        .map(|e| ok(e).file_name())
        .collect();
    assert_eq!(names.len(), 1);
}

/// Mutated variant of a content: one of the three operations, at a given position.
fn mutate(source: &[u8], operation: usize, position: usize, byte: u8) -> Vec<u8> {
    let mut o = source.to_vec();
    if o.is_empty() {
        return o;
    }
    let p = position % o.len();
    match operation % 3 {
        0 => o[p] = byte,
        1 => {
            o.remove(p);
        }
        _ => o.insert(p, byte),
    }
    o
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_prop_arbitrary_bytes_without_panic() {
    let mut runner = TestRunner::new(Config {
        cases: 200,
        failure_persistence: None,
        ..Config::default()
    });
    let strategy = (
        proptest::collection::vec(any::<u8>(), 0..4096),
        "[<>/a-z=\"' &;!?:-]{0,300}",
        (0usize..3, 0usize..10_000, any::<u8>()),
    );
    let outcome = runner.run(&strategy, |(bytes, text, (operation, position, byte))| {
        let origin = Path::new(ORIGIN);
        let mutated = mutate(COMPLETE.as_bytes(), operation, position, byte);
        for entry in [bytes.as_slice(), text.as_bytes(), mutated.as_slice()] {
            let first_one = read_meta(entry, origin);
            // Never a size overrun on less than 4 KiB of data.
            if let Err(CompatError::LimitExceeded { limit, .. }) = &first_one {
                prop_assert!(limit != "taille-meta");
            }
            // An accepted result is consistent: the package name respects the alphabet rule.
            if let Ok(m) = &first_one {
                prop_assert!(validate_package_name(&m.name).is_ok());
            }
            // Deterministic: a second read gives the same result.
            let second = read_meta(entry, origin);
            prop_assert_eq!(first_one, second);
        }
        Ok(())
    });
    assert!(outcome.is_ok(), "property does not hold : {outcome:?}");
}

/// Version as text from its numbers.
fn write_version(numbers: &[u64]) -> String {
    numbers
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Reference comparison: field by field, trailing zeros ignored.
fn reference(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return other,
        }
    }
    Ordering::Equal
}

// exigence: BRIEF-TEST-1
#[test]
fn meta_prop_versions_comparison_total_order() {
    let mut runner = TestRunner::new(Config {
        cases: 300,
        failure_persistence: None,
        ..Config::default()
    });
    let numbers = || proptest::collection::vec(0u64..12, 1..6);
    let outcome = runner.run(&(numbers(), numbers(), numbers()), |(a, b, c)| {
        let (ta, tb, tc) = (write_version(&a), write_version(&b), write_version(&c));
        let cmp = |x: &str, y: &str| compare_versions(x, y);
        // Reflexive.
        prop_assert_eq!(cmp(&ta, &ta), Ok(Ordering::Equal));
        // Antisymmetric.
        let ab = cmp(&ta, &tb).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let ba = cmp(&tb, &ta).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(ab, ba.reverse());
        // Conforms to the reference numeric comparison (not a text comparison).
        prop_assert_eq!(ab, reference(&a, &b));
        // Transitive.
        let bc = cmp(&tb, &tc).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let ac = cmp(&ta, &tc).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        if ab != Ordering::Greater && bc != Ordering::Greater {
            prop_assert!(ac != Ordering::Greater);
        }
        if ab == Ordering::Equal && bc == Ordering::Equal {
            prop_assert_eq!(ac, Ordering::Equal);
        }
        // Zeros appended at the end change nothing.
        let ta0 = format!("{ta}.0.0");
        prop_assert_eq!(cmp(&ta, &ta0), Ok(Ordering::Equal));
        // `Version` and `compare_versions` say the same thing.
        let va = Version::parse(&ta).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let vb = Version::parse(&tb).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(va.cmp(&vb), ab);
        Ok(())
    });
    assert!(outcome.is_ok(), "property does not hold : {outcome:?}");
}
