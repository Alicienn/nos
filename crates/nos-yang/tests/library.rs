//! Tests d'acceptation de la YANG library (RFC 8525 et RFC 7895), des modules annoncés dans le
//! `<hello>` et des jeux de modules (WP111T, contrat WP101).
//!
//! Les documents et les modules viennent de `tests/fixtures/library/` ; tous sont inventés
//! à partir de la structure décrite par les RFC.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use nos_yang::library::{
    Conformance, ModuleEntry, LibraryFormat, LibraryIdentifier, ModuleSet,
    ModuleDirectory, SourceModules,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use nos_yang::errors::YangError;
use proptest::prelude::*;

const RUNNING: &str = "ietf-datastores:running";
const OPERATIONAL: &str = "ietf-datastores:operational";

/// Extraction qui échoue le test avec un message clair (les aides hors `#[test]` n'ont pas droit à `unwrap`).
trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: std::fmt::Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Expected<T> for Option<T> {
    fn expected(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Aides
// ---------------------------------------------------------------------------------------------

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bibliotheque")
}

fn folder_modules() -> PathBuf {
    folder().join("modules")
}

fn read(file: &str) -> Vec<u8> {
    fs::read(folder().join(file)).expected()
}

fn read_text(file: &str) -> String {
    fs::read_to_string(folder().join(file)).expected()
}

fn lines(file: &str) -> Vec<String> {
    read_text(file)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

fn set_from(file: &str, datastore: &str) -> Result<ModuleSet, YangError> {
    ModuleSet::from_library_xml(&read(file), datastore)
}

fn set_simple() -> ModuleSet {
    set_from("yl-8525-simple.xml", RUNNING).expected()
}

/// Erreur d'un résultat qui doit échouer.
fn failure<T>(r: Result<T, YangError>) -> YangError {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

/// Raison d'une `InvalidLibrary`.
fn invalid_reason(e: YangError) -> String {
    match e {
        YangError::InvalidLibrary { reason } => reason,
        other => panic!("BibliothequeInvalide attendue, obtenu {other:?}"),
    }
}

fn names(set: &ModuleSet) -> Vec<&str> {
    set.entries().iter().map(|e| e.name.as_str()).collect()
}

fn text(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

fn expected_value(
    name: &str,
    revision: &str,
    space: &str,
    conformance: Conformance,
    features: &[&str],
    deviations: &[&str],
    sub_modules: &[(&str, &str)],
) -> ModuleEntry {
    ModuleEntry {
        name: name.to_owned(),
        revision: Some(revision.to_owned()),
        namespace: Some(space.to_owned()),
        conformance,
        features: text(features),
        deviations: text(deviations),
        sub_modules: sub_modules
            .iter()
            .map(|(n, r)| ((*n).to_owned(), Some((*r).to_owned())))
            .collect(),
        locations: Vec::new(),
    }
}

/// Les trois entrées de `yl-8525-simple.xml` et de `yl-7895-simple.xml`.
fn expected_simple_entries() -> Vec<ModuleEntry> {
    vec![
        expected_value(
            "ex-biblio",
            "2024-04-01",
            "urn:ex:biblio",
            Conformance::Implemented,
            &["option-a"],
            &["ex-biblio-dev"],
            &[("ex-biblio-sous", "2024-04-01")],
        ),
        expected_value(
            "ex-biblio-dev",
            "2024-04-02",
            "urn:ex:biblio-dev",
            Conformance::Implemented,
            &[],
            &[],
            &[],
        ),
        expected_value(
            "ex-biblio-types",
            "2024-01-01",
            "urn:ex:biblio-types",
            Conformance::ImportOnly,
            &[],
            &[],
            &[],
        ),
    ]
}

fn directory() -> ModuleDirectory {
    ModuleDirectory::new(folder_modules())
}

fn compile(set: &ModuleSet) -> YangContext {
    ContextBuilder::from_set(set, &directory())
        .expected()
        .compile()
        .expected()
}

fn exists(ctx: &YangContext, path: &str) -> bool {
    ctx.node(path).is_ok()
}

/// Document RFC 8525 construit pour B23 : les fragments sont placés dans l'ordre donné.
fn document_ordered(order_modules: [usize; 3], order_blocks: [usize; 4]) -> String {
    let modules = [
        "<module><deviation>ex-biblio-dev</deviation><feature>option-a</feature>\
         <namespace>urn:ex:biblio</namespace><revision>2024-04-01</revision>\
         <submodule><revision>2024-04-01</revision><name>ex-biblio-sous</name></submodule>\
         <name>ex-biblio</name></module>",
        "<module><namespace>urn:ex:biblio-dev</namespace><revision>2024-04-02</revision>\
         <name>ex-biblio-dev</name></module>",
        "<import-only-module><namespace>urn:ex:biblio-types</namespace>\
         <revision>2024-01-01</revision><name>ex-biblio-types</name></import-only-module>",
    ];
    let module_content_set: String = order_modules.iter().map(|i| modules[*i]).collect();
    let blocks = [
        format!("<module-set><name>commun</name>{module_content_set}</module-set>"),
        "<schema><module-set>commun</module-set><name>sch</name></schema>".to_owned(),
        "<datastore><schema>sch</schema>\
         <name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:candidate</name>\
         </datastore>\
         <datastore><schema>sch</schema>\
         <name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:running</name>\
         </datastore>"
            .to_owned(),
        "<content-id>c-001</content-id>".to_owned(),
    ];
    let body: String = order_blocks.iter().map(|i| blocks[*i].as_str()).collect();
    format!(
        "<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">{body}</yang-library>"
    )
}

// ---------------------------------------------------------------------------------------------
// B01 à B06 : lecture
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b01_read_8525_simple() {
    let set = set_from("yl-8525-simple.xml", RUNNING).expected();
    assert_eq!(set.entries(), expected_simple_entries().as_slice());
    assert_eq!(set.identifier_content(), Some("c-001"));
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
}

// exigence: BRIEF-TEST-3
#[test]
fn b01_candidate_gives_same_set_as_running() {
    let running = set_from("yl-8525-simple.xml", RUNNING).expected();
    let candidate = set_from("yl-8525-simple.xml", "ietf-datastores:candidate").expected();
    assert_eq!(running, candidate);
}

// exigence: BRIEF-TEST-3
#[test]
fn b01_locations_location() {
    let xml = "<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module-set><name>m</name>\
        <module><name>ex-loc</name><revision>2024-01-01</revision>\
        <namespace>urn:ex:loc</namespace>\
        <location>https://exemple.invalid/b</location>\
        <location>https://exemple.invalid/a</location></module>\
        </module-set>\
        <schema><name>s</name><module-set>m</module-set></schema>\
        <datastore><name xmlns:ds=\"urn:ietf:params:xml:ns:yang:ietf-datastores\">ds:running</name>\
        <schema>s</schema></datastore>\
        <content-id>c-loc</content-id></yang-library>";
    let set = ModuleSet::from_library_xml(xml.as_bytes(), RUNNING).expected();
    assert_eq!(set.entries().len(), 1);
    assert_eq!(
        set.entries()[0].locations,
        text(&["https://exemple.invalid/a", "https://exemple.invalid/b"])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b02_running_datastore_schema() {
    let set = set_from("yl-8525-multi.xml", RUNNING).expected();
    assert_eq!(
        names(&set),
        ["ex-biblio", "ex-biblio-dev", "ex-biblio-types"]
    );
    assert_eq!(set.identifier_content(), Some("c-002"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b02_operational_datastore_schema_is_union() {
    let set = set_from("yl-8525-multi.xml", OPERATIONAL).expected();
    assert_eq!(
        names(&set),
        [
            "ex-biblio",
            "ex-biblio-dev",
            "ex-biblio-etat",
            "ex-biblio-types"
        ]
    );
    let state = set
        .entries()
        .iter()
        .find(|e| e.name == "ex-biblio-etat")
        .expected();
    assert_eq!(state.conformance, Conformance::Implemented);
    assert_eq!(state.revision.as_deref(), Some("2024-04-01"));
    assert_eq!(state.namespace.as_deref(), Some("urn:ex:biblio-etat"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b03_datastore_absent() {
    let e = failure(set_from("yl-8525-simple.xml", OPERATIONAL));
    let reason = invalid_reason(e);
    assert!(
        reason.contains("operational"),
        "la raison doit nommer le datastore : {reason}"
    );
}

// exigence: RFC7895-2.1.2-MUST-1, RFC7895-2.2-MUST-1
#[test]
fn b04_read_7895() {
    let set = set_from("yl-7895-simple.xml", RUNNING).expected();
    assert_eq!(set.entries(), expected_simple_entries().as_slice());
    assert_eq!(
        set.entries()[0].sub_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    assert_eq!(set.identifier_content(), Some("m-042"));
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc7895));
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b04_datastore_ignored_for_7895() {
    let a = set_from("yl-7895-simple.xml", RUNNING).expected();
    let b = set_from("yl-7895-simple.xml", OPERATIONAL).expected();
    let c = set_from("yl-7895-simple.xml", "n-importe-quoi").expected();
    assert_eq!(a, b);
    assert_eq!(a, c);
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b04_deviation_module_present_in_set() {
    let set = set_from("yl-7895-simple.xml", RUNNING).expected();
    let principal = &set.entries()[0];
    assert_eq!(principal.deviations, text(&["ex-biblio-dev"]));
    let dev = set
        .entries()
        .iter()
        .find(|e| e.name == "ex-biblio-dev")
        .expected();
    assert_eq!(dev.conformance, Conformance::Implemented);
    assert_eq!(dev.revision.as_deref(), Some("2024-04-02"));
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b04_conformance_type_import_and_implement() {
    let set = set_from("yl-7895-simple.xml", RUNNING).expected();
    let conformances: Vec<Conformance> = set.entries().iter().map(|e| e.conformance).collect();
    assert_eq!(
        conformances,
        [
            Conformance::Implemented,
            Conformance::Implemented,
            Conformance::ImportOnly
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b05_two_formats_8525_priority() {
    let set = set_from("yl-deux-formats.xml", RUNNING).expected();
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
    assert_eq!(set.identifier_content(), Some("c-A"));
    assert_eq!(names(&set), ["ex-version-a"]);
}

// exigence: BRIEF-TEST-3
#[test]
fn b06_roots_accepted() {
    let doc = read_text("yl-8525-simple.xml");
    let in_data = format!("<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">{doc}</data>");
    let reply = format!(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"7\">\
         <data>{doc}</data></rpc-reply>"
    );
    let direct = ModuleSet::from_library_xml(doc.as_bytes(), RUNNING).expected();
    let via_data = ModuleSet::from_library_xml(in_data.as_bytes(), RUNNING).expected();
    let via_reply = ModuleSet::from_library_xml(reply.as_bytes(), RUNNING).expected();
    assert_eq!(direct, via_data);
    assert_eq!(direct, via_reply);
    assert_eq!(direct.entries(), expected_simple_entries().as_slice());
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b06_root_modules_state_in_rpc_reply() {
    let doc = read_text("yl-7895-simple.xml");
    let reply = format!(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"8\">\
         <data>{doc}</data></rpc-reply>"
    );
    let direct = ModuleSet::from_library_xml(doc.as_bytes(), RUNNING).expected();
    let via_reply = ModuleSet::from_library_xml(reply.as_bytes(), RUNNING).expected();
    assert_eq!(direct, via_reply);
    assert_eq!(direct.identifier_content(), Some("m-042"));
}

// ---------------------------------------------------------------------------------------------
// B07 à B11 : erreurs de lecture
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b07_namespace_verified() {
    let reason = invalid_reason(failure(set_from("yl-erreur-espace.xml", RUNNING)));
    assert!(reason.contains("namespace"), "{reason}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b08_mandatory_field() {
    let reason = invalid_reason(failure(set_from("yl-erreur-sans-ns.xml", RUNNING)));
    assert!(reason.contains("namespace"), "{reason}");
    assert!(reason.contains("ex-biblio"), "{reason}");
}

// exigence: RFC7895-2.2-MUST-1
#[test]
fn b08_mandatory_conformance_type_7895() {
    let xml = "<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module-set-id>m-1</module-set-id>\
        <module><name>ex-biblio</name><revision>2024-04-01</revision>\
        <namespace>urn:ex:biblio</namespace></module></modules-state>";
    let reason = invalid_reason(failure(ModuleSet::from_library_xml(
        xml.as_bytes(),
        RUNNING,
    )));
    assert!(reason.contains("conformance-type"), "{reason}");
    assert!(reason.contains("ex-biblio"), "{reason}");
}

// exigence: RFC7895-2.1.2-MUST-1
#[test]
fn b08_module_set_id_mandatory_7895() {
    let xml = "<modules-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">\
        <module><name>ex-biblio</name><revision>2024-04-01</revision>\
        <namespace>urn:ex:biblio</namespace>\
        <conformance-type>implement</conformance-type></module></modules-state>";
    let reason = invalid_reason(failure(ModuleSet::from_library_xml(
        xml.as_bytes(),
        RUNNING,
    )));
    assert!(reason.contains("module-set-id"), "{reason}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b09_unknown_schema() {
    let reason = invalid_reason(failure(set_from("yl-erreur-schema.xml", RUNNING)));
    assert!(reason.contains("sch-fantome"), "{reason}");
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b10_two_revisions() {
    let e = failure(set_from("yl-erreur-deux-revisions.xml", RUNNING));
    match e {
        YangError::RevisionConflict { name, revisions } => {
            assert_eq!(name, "ex-biblio");
            assert_eq!(revisions, text(&["2024-04-01", "2024-05-01"]));
        }
        other => panic!("RevisionEnConflit attendue, obtenu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_xml_malformed() {
    let e = failure(set_from("yl-erreur-mal-forme.xml", RUNNING));
    assert!(
        matches!(e, YangError::InvalidLibrary { .. }),
        "{e:?}"
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_doctype_refused_without_expanding_entity() {
    let e = failure(set_from("yl-erreur-doctype.xml", RUNNING));
    let reason = invalid_reason(e);
    assert!(reason.contains("DOCTYPE"), "{reason}");
    assert!(
        !reason.contains("entite-developpee-boum"),
        "l'entité ne doit jamais être développée : {reason}"
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b11_degenerate_entries_without_panic() {
    for bytes in [
        Vec::new(),
        vec![0xff, 0xfe, 0x00],
        b"<".to_vec(),
        b"<yang-library".to_vec(),
        b"pas du xml".to_vec(),
        b"<autre-racine/>".to_vec(),
    ] {
        let e = failure(ModuleSet::from_library_xml(&bytes, RUNNING));
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{bytes:?} : {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// B12 à B14 : capacités du hello
// ---------------------------------------------------------------------------------------------

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_capabilities_modules_1_0() {
    let set = ModuleSet::from_capabilities(&lines("hello-capacites.txt")).expected();
    let mut v10 =
        ModuleEntry::new_value("ex-biblio-v10", Some("2023-05-05"), Conformance::Implemented);
    v10.namespace = Some("urn:ex:biblio-v10".to_owned());
    v10.features = text(&["f1", "f2"]);
    v10.deviations = text(&["ex-biblio-dev"]);
    let mut types = ModuleEntry::new_value(
        "ex-biblio-types",
        Some("2024-01-01"),
        Conformance::Implemented,
    );
    types.namespace = Some("urn:ex:biblio-types".to_owned());
    // Les entrées sont triées par nom : `example-biblio-types` avant `example-biblio-v10`.
    assert_eq!(set.entries(), [types, v10].as_slice());
    assert_eq!(set.format_source(), None);
    assert_eq!(set.identifier_content(), None);
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_capabilities_without_module_ignored() {
    let set = ModuleSet::from_capabilities(&text(&[
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:candidate:1.0",
        "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=m-042",
    ]))
    .expected();
    assert!(set.entries().is_empty());
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_decoded_percentage_values() {
    let set = ModuleSet::from_capabilities(&text(&[
        "urn:ex:pct?module=ex%2Dpct&revision=2024-02-02&features=a%2Db,c&unknown=zzz",
    ]))
    .expected();
    assert_eq!(set.entries().len(), 1);
    let e = &set.entries()[0];
    assert_eq!(e.name, "ex-pct");
    assert_eq!(e.features, text(&["a-b", "c"]));
    assert_eq!(e.revision.as_deref(), Some("2024-02-02"));
    assert_eq!(e.namespace.as_deref(), Some("urn:ex:pct"));
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_revision_and_empty_lists() {
    let set = ModuleSet::from_capabilities(&text(&[
        "urn:ex:vide?module=ex-vide&revision=&features=&deviations=",
    ]))
    .expected();
    let e = &set.entries()[0];
    assert_eq!(e.revision, None);
    assert!(e.features.is_empty());
    assert!(e.deviations.is_empty());
    assert_eq!(e.conformance, Conformance::Implemented);
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_empty_namespace_refused() {
    for capability in ["?module=ex-vide&revision=2024-01-01", "?module=ex-vide"] {
        let e = failure(ModuleSet::from_capabilities(&text(&[capability])));
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{capability} : {e:?}"
        );
    }
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_capability_errors() {
    for capability in [
        "urn:ex:x?module=&revision=2024-01-01",
        "urn:ex:x?module=a&module=b",
        "urn:ex:x?module=a%zz",
    ] {
        let e = failure(ModuleSet::from_capabilities(&text(&[capability])));
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{capability} : {e:?}"
        );
    }
}

// exigence: RFC6020-5.6.4-MUST-1
#[test]
fn b12_same_module_twice_merges_two_conflicting_revisions() {
    let set = ModuleSet::from_capabilities(&text(&[
        "urn:ex:m?module=ex-m&revision=2024-01-01&features=a",
        "urn:ex:m?module=ex-m&revision=2024-01-01&features=b",
    ]))
    .expected();
    assert_eq!(set.entries().len(), 1);
    assert_eq!(set.entries()[0].features, text(&["a", "b"]));

    let e = failure(ModuleSet::from_capabilities(&text(&[
        "urn:ex:m?module=ex-m&revision=2024-01-01",
        "urn:ex:m?module=ex-m&revision=2024-02-02",
    ])));
    match e {
        YangError::RevisionConflict { name, revisions } => {
            assert_eq!(name, "ex-m");
            assert_eq!(revisions, text(&["2024-01-01", "2024-02-02"]));
        }
        other => panic!("RevisionEnConflit attendue, obtenu {other:?}"),
    }
}

// exigence: RFC7950-5.6.4-MUST-2, RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b13_identifier_rfc7895() {
    let id = LibraryIdentifier::from_capabilities(&lines("hello-capacites.txt")).expected();
    assert_eq!(
        id,
        Some(LibraryIdentifier::Rfc7895 {
            revision: "2016-06-21".to_owned(),
            module_set_id: "m-042".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2, RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b13_identifier_rfc8525() {
    let id = LibraryIdentifier::from_capabilities(&lines("hello-yl11.txt")).expected();
    assert_eq!(
        id,
        Some(LibraryIdentifier::Rfc8525 {
            revision: "2019-01-04".to_owned(),
            content_id: "c-001".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_without_capability_yang_library() {
    let id =
        LibraryIdentifier::from_capabilities(&text(&["urn:ietf:params:netconf:base:1.1"]))
            .expected();
    assert_eq!(id, None);
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_rfc8525_priority_when_both_announced() {
    let mut caps = lines("hello-capacites.txt");
    caps.extend(lines("hello-yl11.txt"));
    let id = LibraryIdentifier::from_capabilities(&caps).expected();
    assert_eq!(
        id,
        Some(LibraryIdentifier::Rfc8525 {
            revision: "2019-01-04".to_owned(),
            content_id: "c-001".to_owned(),
        })
    );
}

// exigence: RFC7950-5.6.4-MUST-2
#[test]
fn b13_unknown_version_ignored() {
    let id = LibraryIdentifier::from_capabilities(&text(&[
        "urn:ietf:params:netconf:capability:yang-library:2.0?revision=2030-01-01&content-id=x",
    ]))
    .expected();
    assert_eq!(id, None);
}

// exigence: RFC7950-5.6.4-MUST-3, RFC7950-5.6.4-MUST-4
#[test]
fn b14_incomplete_identifier() {
    let e = failure(LibraryIdentifier::from_capabilities(&lines(
        "hello-yl-incomplet.txt",
    )));
    let reason = invalid_reason(e);
    assert!(reason.contains("module-set-id"), "{reason}");
}

// exigence: RFC7950-5.6.4-MUST-3
#[test]
fn b14_mandatory_revision() {
    let e = failure(LibraryIdentifier::from_capabilities(&text(&[
        "urn:ietf:params:netconf:capability:yang-library:1.0?module-set-id=m-1",
    ])));
    let reason = invalid_reason(e);
    assert!(reason.contains("revision"), "{reason}");
}

// exigence: RFC7950-5.6.4-MUST-4
#[test]
fn b14_content_id_mandatory_in_1_1() {
    let e = failure(LibraryIdentifier::from_capabilities(&text(&[
        "urn:ietf:params:netconf:capability:yang-library:1.1?revision=2019-01-04",
    ])));
    let reason = invalid_reason(e);
    assert!(reason.contains("content-id"), "{reason}");
}

// exigence: RFC7950-5.6.4-MUST-4
#[test]
fn b14_empty_parameter_refused() {
    let e = failure(LibraryIdentifier::from_capabilities(&text(&[
        "urn:ietf:params:netconf:capability:yang-library:1.0?revision=2016-06-21&module-set-id=",
    ])));
    let reason = invalid_reason(e);
    assert!(reason.contains("module-set-id"), "{reason}");
}

// ---------------------------------------------------------------------------------------------
// B15, B16 : opérations sur les jeux
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b15_complete_with_sorted_union() {
    let mut set = set_simple();
    let caps = ModuleSet::from_capabilities(&lines("hello-capacites.txt")).expected();
    set.complete_with(&caps).expected();

    assert_eq!(
        names(&set),
        [
            "ex-biblio",
            "ex-biblio-dev",
            "ex-biblio-types",
            "ex-biblio-v10"
        ]
    );
    // Même module à la même révision : une seule entrée, `Implemented` l'emporte.
    let types = set
        .entries()
        .iter()
        .find(|e| e.name == "ex-biblio-types")
        .expected();
    assert_eq!(types.conformance, Conformance::Implemented);
    assert_eq!(types.revision.as_deref(), Some("2024-01-01"));
    // Les entrées propres au premier jeu sont inchangées.
    assert_eq!(set.entries()[0], expected_simple_entries()[0]);
    // Ce que l'équipement a annoncé est conservé.
    assert_eq!(set.identifier_content(), Some("c-001"));
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b15_complete_with_conflicting_implemented_revisions() {
    let mut set = set_simple();
    let prior = set.clone();
    let other = ModuleSet::from_entries(vec![ModuleEntry::new_value(
        "ex-biblio",
        Some("2024-05-01"),
        Conformance::Implemented,
    )])
    .expected();
    let e = failure(set.complete_with(&other));
    match e {
        YangError::RevisionConflict { name, revisions } => {
            assert_eq!(name, "ex-biblio");
            assert_eq!(revisions, text(&["2024-04-01", "2024-05-01"]));
        }
        other => panic!("RevisionEnConflit attendue, obtenu {other:?}"),
    }
    assert_eq!(set, prior, "en cas d'erreur le jeu reste inchangé");
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b15_complete_with_imported_revision_kept_aside() {
    let mut set = set_simple();
    let other = ModuleSet::from_entries(vec![ModuleEntry::new_value(
        "ex-biblio",
        Some("2024-05-01"),
        Conformance::ImportOnly,
    )])
    .expected();
    set.complete_with(&other).expected();
    let revisions: Vec<(&str, Option<&str>)> = set
        .entries()
        .iter()
        .map(|e| (e.name.as_str(), e.revision.as_deref()))
        .collect();
    assert_eq!(
        revisions,
        [
            ("ex-biblio", Some("2024-04-01")),
            ("ex-biblio", Some("2024-05-01")),
            ("ex-biblio-dev", Some("2024-04-02")),
            ("ex-biblio-types", Some("2024-01-01")),
        ]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b15_complete_with_reunited_lists() {
    let mut a = ModuleEntry::new_value("ex-m", Some("2024-01-01"), Conformance::Implemented);
    a.features = text(&["x", "y"]);
    a.deviations = text(&["d1"]);
    let mut b = ModuleEntry::new_value("ex-m", Some("2024-01-01"), Conformance::Implemented);
    b.features = text(&["y", "z"]);
    b.deviations = text(&["d2"]);
    let mut set = ModuleSet::from_entries(vec![a]).expected();
    set.complete_with(&ModuleSet::from_entries(vec![b]).expected())
        .expected();
    assert_eq!(set.entries().len(), 1);
    assert_eq!(set.entries()[0].features, text(&["x", "y", "z"]));
    assert_eq!(set.entries()[0].deviations, text(&["d1", "d2"]));
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_retain() {
    let mut set = set_simple();
    set.retain(|e| !e.name.ends_with("-dev"));
    assert_eq!(names(&set), ["ex-biblio", "ex-biblio-types"]);
    assert_eq!(set.entries()[0], expected_simple_entries()[0]);
    assert_eq!(set.entries()[1], expected_simple_entries()[2]);
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_retain_all_and_nothing() {
    let mut everything = set_simple();
    everything.retain(|_| true);
    assert_eq!(everything.entries(), expected_simple_entries().as_slice());
    let mut nothing = set_simple();
    nothing.retain(|_| false);
    assert!(nothing.entries().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_from_entries_sorted_and_normalized() {
    let mut a = ModuleEntry::new_value("zz", Some("2024-01-01"), Conformance::Implemented);
    a.features = text(&["b", "a", "b"]);
    let b = ModuleEntry::new_value("aa", Some("2024-03-03"), Conformance::ImportOnly);
    let c = ModuleEntry::new_value("aa", None, Conformance::ImportOnly);
    let set = ModuleSet::from_entries(vec![a, b, c]).expected();
    let order: Vec<(&str, Option<&str>)> = set
        .entries()
        .iter()
        .map(|e| (e.name.as_str(), e.revision.as_deref()))
        .collect();
    assert_eq!(
        order,
        [
            ("aa", None),
            ("aa", Some("2024-03-03")),
            ("zz", Some("2024-01-01"))
        ]
    );
    assert_eq!(set.entries()[2].features, text(&["a", "b"]));
    assert_eq!(set.identifier_content(), None);
    assert_eq!(set.format_source(), None);
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b16_from_entries_refuses_two_implemented_revisions() {
    let e = failure(ModuleSet::from_entries(vec![
        ModuleEntry::new_value("m", Some("2024-01-01"), Conformance::Implemented),
        ModuleEntry::new_value("m", Some("2024-02-02"), Conformance::Implemented),
    ]));
    match e {
        YangError::RevisionConflict { name, revisions } => {
            assert_eq!(name, "m");
            assert_eq!(revisions, text(&["2024-01-01", "2024-02-02"]));
        }
        other => panic!("RevisionEnConflit attendue, obtenu {other:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b16_from_entries_refuses_violated_invariants() {
    let mut imported_with_option =
        ModuleEntry::new_value("m", Some("2024-01-01"), Conformance::ImportOnly);
    imported_with_option.features = text(&["f"]);
    let mut imported_with_deviation =
        ModuleEntry::new_value("m", Some("2024-01-01"), Conformance::ImportOnly);
    imported_with_deviation.deviations = text(&["d"]);
    for entries in [
        vec![imported_with_option],
        vec![imported_with_deviation],
        vec![
            ModuleEntry::new_value("m", Some("2024-01-01"), Conformance::Implemented),
            ModuleEntry::new_value("m", Some("2024-01-01"), Conformance::Implemented),
        ],
        vec![ModuleEntry::new_value("", None, Conformance::Implemented)],
    ] {
        let e = failure(ModuleSet::from_entries(entries.clone()));
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{entries:?} : {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// B17 à B20 : construction d'un contexte depuis un jeu
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-3
#[test]
fn b17_compile_from_set_features_and_deviations() {
    let ctx = compile(&set_simple());
    // Fonctionnalité activée par le jeu : le nœud existe.
    assert!(exists(&ctx, "/ex-biblio:racine/noeud-a"));
    // Fonctionnalité non activée : le nœud n'existe pas.
    let e = failure(ctx.node("/ex-biblio:racine/noeud-b").map(|_| ()));
    assert!(matches!(e, YangError::NodeMissing { .. }), "{e:?}");
    // Déviation `not-supported` appliquée : le nœud n'existe pas.
    let e = failure(ctx.node("/ex-biblio:racine/supprime").map(|_| ()));
    assert!(matches!(e, YangError::NodeMissing { .. }), "{e:?}");
    // Un nœud sans condition ni déviation existe, ainsi que celui du sous-module.
    assert!(exists(&ctx, "/ex-biblio:racine/toujours"));
    assert!(exists(&ctx, "/ex-biblio:racine-sous/valeur-sous"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_context_modules() {
    let ctx = compile(&set_simple());
    let types = ctx.module("ex-biblio-types").expected();
    assert!(!types.implemented);
    let principal = ctx.module("ex-biblio").expected();
    assert!(principal.implemented);
    assert_eq!(principal.revision.as_deref(), Some("2024-04-01"));
    assert_eq!(principal.active_features, text(&["option-a"]));
    assert_eq!(principal.deviations, text(&["ex-biblio-dev"]));
    assert_eq!(
        principal.sub_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    let dev = ctx.module("ex-biblio-dev").expected();
    assert!(dev.implemented);
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_no_feature_guessed() {
    let mut entry = set_simple().entries()[0].clone();
    entry.features.clear();
    let mut entries = set_simple().entries().to_vec();
    entries[0] = entry;
    let set = ModuleSet::from_entries(entries).expected();
    let ctx = compile(&set);
    assert!(!exists(&ctx, "/ex-biblio:racine/noeud-a"));
    assert!(!exists(&ctx, "/ex-biblio:racine/noeud-b"));
    assert!(exists(&ctx, "/ex-biblio:racine/toujours"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_yang_1_0_modules_and_features() {
    let mut v10 =
        ModuleEntry::new_value("ex-biblio-v10", Some("2023-05-05"), Conformance::Implemented);
    v10.features = text(&["f1"]);
    let set = ModuleSet::from_entries(vec![v10]).expected();
    let ctx = compile(&set);
    assert!(exists(&ctx, "/ex-biblio-v10:racine-v10/toujours-v10"));
    assert!(exists(&ctx, "/ex-biblio-v10:racine-v10/par-f1"));
    assert!(!exists(&ctx, "/ex-biblio-v10:racine-v10/par-f2"));
}

// exigence: BRIEF-TEST-3, RFC7895-2.2-MUST-1
#[test]
fn b17_deviation_cited_but_absent_from_set() {
    let caps = ModuleSet::from_capabilities(&lines("hello-capacites.txt")).expected();
    let e = failure(ContextBuilder::from_set(&caps, &directory()));
    let reason = invalid_reason(e);
    assert!(reason.contains("ex-biblio-dev"), "{reason}");
}

// exigence: BRIEF-TEST-3
#[test]
fn b17_multi_operational_set_compiles_with_state_module() {
    let set = set_from("yl-8525-multi.xml", OPERATIONAL).expected();
    let ctx = compile(&set);
    assert!(exists(&ctx, "/ex-biblio-etat:etat/compteur"));
    assert!(exists(&ctx, "/ex-biblio:racine/noeud-a"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b18_missing_module() {
    let set = ModuleSet::from_entries(vec![ModuleEntry::new_value(
        "ex-absent",
        Some("2024-01-01"),
        Conformance::Implemented,
    )])
    .expected();
    let e = failure(ContextBuilder::from_set(&set, &directory()));
    assert_eq!(
        e,
        YangError::ModuleMissing {
            name: "ex-absent".to_owned(),
            revision: Some("2024-01-01".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b18_revision_absent_from_directory() {
    let set = ModuleSet::from_entries(vec![ModuleEntry::new_value(
        "ex-biblio-types",
        Some("2030-01-01"),
        Conformance::ImportOnly,
    )])
    .expected();
    let e = failure(ContextBuilder::from_set(&set, &directory()));
    assert_eq!(
        e,
        YangError::ModuleMissing {
            name: "ex-biblio-types".to_owned(),
            revision: Some("2030-01-01".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_directory_without_revision_in_name() {
    let (module_text, format) = directory()
        .module_text("ex-biblio-v10", Some("2023-05-05"))
        .expected()
        .expected();
    assert_eq!(format, FormatSource::Yang);
    assert!(module_text.contains("module ex-biblio-v10"));
    assert!(module_text.contains("revision 2023-05-05"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_directory_bad_revision_without_revision_in_name() {
    let r = directory()
        .module_text("ex-biblio-v10", Some("2023-05-06"))
        .expected();
    assert_eq!(r, None);
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_directory_revision_in_name_and_newer() {
    let (t, f) = directory()
        .module_text("ex-biblio", Some("2024-04-01"))
        .expected()
        .expected();
    assert_eq!(f, FormatSource::Yang);
    assert!(t.contains("module ex-biblio {"));
    let (t2, _) = directory()
        .module_text("ex-biblio", None)
        .expected()
        .expected();
    assert_eq!(t, t2);
    let (t3, _) = directory()
        .module_text("ex-biblio-v10", None)
        .expected()
        .expected();
    assert!(t3.contains("module ex-biblio-v10"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_directory_refuses_dangerous_names() {
    for (name, revision) in [
        ("../ex-biblio", Some("2024-04-01")),
        ("ex-biblio/../ex-biblio", None),
        ("", None),
        ("ex biblio", None),
        ("ex-biblio", Some("2024-4-1")),
        ("ex-biblio", Some("../x")),
    ] {
        let r = directory().module_text(name, revision).expected();
        assert_eq!(r, None, "{name:?} {revision:?}");
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b19_directory_module_absent() {
    let r = directory().module_text("ex-absent", None).expected();
    assert_eq!(r, None);
}

/// Source en mémoire qui compte les appels.
struct CountedSource {
    table: HashMap<String, String>,
    calls: Mutex<Vec<(String, Option<String>)>>,
}

impl CountedSource {
    fn new_value() -> CountedSource {
        let mut table = HashMap::new();
        for entry in fs::read_dir(folder_modules()).expected() {
            let path = entry.expected().path();
            let file = path.file_name().expected().to_string_lossy().into_owned();
            let name = file
                .split(['@', '.'])
                .next()
                .unwrap_or_default()
                .to_owned();
            table.insert(name, fs::read_to_string(&path).expected());
        }
        CountedSource {
            table,
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(String, Option<String>)> {
        self.calls.lock().expected().clone()
    }
}

impl SourceModules for CountedSource {
    fn module_text(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Result<Option<(String, FormatSource)>, YangError> {
        self.calls
            .lock()
            .expected()
            .push((name.to_owned(), revision.map(str::to_owned)));
        Ok(self.table.get(name).map(|t| (t.clone(), FormatSource::Yang)))
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b20_custom_source_one_request_per_module() {
    let set = set_simple();
    let source = CountedSource::new_value();
    let builder = ContextBuilder::from_set(&set, &source).expected();
    let calls = source.calls();

    for e in set.entries() {
        let requests = calls
            .iter()
            .filter(|(n, r)| n == &e.name && r == &e.revision)
            .count();
        assert_eq!(
            requests, 1,
            "{} doit être demandé exactement une fois",
            e.name
        );
    }
    // Chaque nom n'est demandé qu'une fois, sous-module compris.
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    for (n, _) in &calls {
        *by_name.entry(n.as_str()).or_default() += 1;
    }
    for (name, n) in &by_name {
        assert!(*n <= 1, "{name} demandé {n} fois");
    }
    for name in by_name.keys() {
        assert!(
            [
                "ex-biblio",
                "ex-biblio-dev",
                "ex-biblio-types",
                "ex-biblio-sous"
            ]
            .contains(name),
            "demande inattendue : {name}"
        );
    }
    // Le résultat est utilisable.
    let ctx = builder.compile().expected();
    assert!(exists(&ctx, "/ex-biblio:racine/noeud-a"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b20_source_without_module_gives_missing_module() {
    let set = set_simple();
    let mut source = CountedSource::new_value();
    source.table.remove("ex-biblio-types");
    let e = failure(ContextBuilder::from_set(&set, &source));
    assert_eq!(
        e,
        YangError::ModuleMissing {
            name: "ex-biblio-types".to_owned(),
            revision: Some("2024-01-01".to_owned()),
        }
    );
}

// ---------------------------------------------------------------------------------------------
// B21 à B24 : génération de la YANG library et empreinte
// ---------------------------------------------------------------------------------------------

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_library_round_trip() {
    let ctx = compile(&set_simple());
    let xml = ctx.xml_library();
    let reread = ModuleSet::from_library_xml(xml.as_bytes(), RUNNING).expected();
    assert_eq!(reread, ctx.library());
    assert_eq!(
        reread.identifier_content(),
        Some(ctx.fingerprint().to_string().as_str())
    );
    assert_eq!(reread.format_source(), Some(LibraryFormat::Rfc8525));
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_document_form() {
    let ctx = compile(&set_simple());
    let xml = ctx.xml_library();
    assert!(
        xml.starts_with("<yang-library xmlns=\"urn:ietf:params:xml:ns:yang:ietf-yang-library\">"),
        "{xml}"
    );
    assert!(xml.ends_with("</yang-library>"), "{xml}");
    assert!(
        xml.contains(&format!("<content-id>{}</content-id>", ctx.fingerprint())),
        "{xml}"
    );
    assert_eq!(xml, ctx.xml_library(), "sortie déterministe");
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b21_context_library() {
    let ctx = compile(&set_simple());
    let set = ctx.library();
    assert_eq!(
        names(&set),
        ["ex-biblio", "ex-biblio-dev", "ex-biblio-types"]
    );
    let principal = &set.entries()[0];
    assert_eq!(principal.conformance, Conformance::Implemented);
    assert_eq!(principal.features, text(&["option-a"]));
    assert_eq!(principal.deviations, text(&["ex-biblio-dev"]));
    assert_eq!(principal.namespace.as_deref(), Some("urn:ex:biblio"));
    assert_eq!(
        principal.sub_modules,
        vec![("ex-biblio-sous".to_owned(), Some("2024-04-01".to_owned()))]
    );
    assert_eq!(set.entries()[2].conformance, Conformance::ImportOnly);
    assert_eq!(
        set.identifier_content(),
        Some(ctx.fingerprint().to_string().as_str())
    );
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
}

/// Jeu de B01 avec la fonctionnalité `option-b` en plus sur `example-biblio`.
fn set_with_option_b() -> ModuleSet {
    let mut entries = set_simple().entries().to_vec();
    entries[0].features.push("option-b".to_owned());
    ModuleSet::from_entries(entries).expected()
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_changes_when_content_changes() {
    let ctx_a = compile(&set_simple());
    let ctx_b = compile(&set_with_option_b());
    assert!(exists(&ctx_b, "/ex-biblio:racine/noeud-b"));
    assert_ne!(ctx_a.fingerprint(), ctx_b.fingerprint());

    let id_a = ctx_a
        .library()
        .identifier_content()
        .map(str::to_owned);
    let id_b = ctx_b
        .library()
        .identifier_content()
        .map(str::to_owned);
    assert!(id_a.is_some());
    assert!(id_b.is_some());
    assert_ne!(id_a, id_b);

    let reread_a =
        ModuleSet::from_library_xml(ctx_a.xml_library().as_bytes(), RUNNING)
            .expected();
    let reread_b =
        ModuleSet::from_library_xml(ctx_b.xml_library().as_bytes(), RUNNING)
            .expected();
    assert_ne!(reread_a.identifier_content(), reread_b.identifier_content());
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_identical_for_recompiled_context() {
    let ctx_1 = compile(&set_with_option_b());
    let ctx_2 = compile(&set_with_option_b());
    assert_eq!(ctx_1.fingerprint(), ctx_2.fingerprint());
    assert_eq!(
        ctx_1.library().identifier_content(),
        ctx_2.library().identifier_content()
    );
    assert_eq!(ctx_1.xml_library(), ctx_2.xml_library());
}

// exigence: RFC8525-3-MUST-1
#[test]
fn b22_content_id_changes_with_one_less_deviation() {
    // Jeu fermé `example-biblio` + `example-biblio-types` : la déviation et son module sont retirés
    // ensemble (un module `Implemented` du jeu s'appliquerait même sans être cité).
    let mut entries = set_simple().entries().to_vec();
    entries[0].deviations.clear();
    entries.retain(|e| e.name != "ex-biblio-dev");
    let without_deviation = ModuleSet::from_entries(entries).expected();
    assert_eq!(names(&without_deviation), ["ex-biblio", "ex-biblio-types"]);
    let ctx_without = compile(&without_deviation);
    let ctx_with = compile(&set_simple());
    assert!(exists(&ctx_without, "/ex-biblio:racine/supprime"));
    assert!(!exists(&ctx_with, "/ex-biblio:racine/supprime"));
    assert_ne!(ctx_without.fingerprint(), ctx_with.fingerprint());
    assert_ne!(
        ctx_without.library().identifier_content(),
        ctx_with.library().identifier_content()
    );
    assert_eq!(without_deviation.fingerprint(), ctx_without.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn b23_order_independent() {
    let reference = set_simple();
    let permutations_modules = [[0, 1, 2], [2, 1, 0], [1, 2, 0]];
    let permutations_blocks = [[0, 1, 2, 3], [3, 2, 1, 0], [2, 3, 1, 0]];
    for order_modules in permutations_modules {
        for order_blocks in permutations_blocks {
            let doc = document_ordered(order_modules, order_blocks);
            let set = ModuleSet::from_library_xml(doc.as_bytes(), RUNNING).expected();
            assert_eq!(set, reference, "{order_modules:?} {order_blocks:?}");
        }
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_set_fingerprint_equals_context_fingerprint() {
    let set = set_simple();
    let ctx = compile(&set);
    assert_eq!(set.fingerprint(), ctx.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_fingerprint_depends_on_features_and_deviations() {
    let base = set_simple();
    let with_b = set_with_option_b();
    assert_ne!(base.fingerprint(), with_b.fingerprint());

    let mut entries = base.entries().to_vec();
    entries[0].deviations.clear();
    let without_deviation = ModuleSet::from_entries(entries).expected();
    assert_ne!(base.fingerprint(), without_deviation.fingerprint());

    let mut entries = base.entries().to_vec();
    entries[2].conformance = Conformance::Implemented;
    let types_implemented = ModuleSet::from_entries(entries).expected();
    assert_ne!(base.fingerprint(), types_implemented.fingerprint());

    let mut entries = base.entries().to_vec();
    entries[1].revision = Some("2024-04-03".to_owned());
    let other_revision = ModuleSet::from_entries(entries).expected();
    assert_ne!(base.fingerprint(), other_revision.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn b24_fingerprint_does_not_depend_on_set_source() {
    // Le même contenu lu en RFC 8525 et en RFC 7895 a la même empreinte.
    let a = set_from("yl-8525-simple.xml", RUNNING).expected();
    let b = set_from("yl-7895-simple.xml", RUNNING).expected();
    assert_eq!(a.fingerprint(), b.fingerprint());
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-3
    #[test]
    fn b23_depuis_entrees_ordre_indifferent(
        entries in Just(expected_simple_entries()).prop_shuffle()
    ) {
        let set = ModuleSet::from_entries(entries).expected();
        let expected = expected_simple_entries();
        prop_assert_eq!(set.entries(), expected.as_slice());
        prop_assert_eq!(set.fingerprint(), set_simple().fingerprint());
    }
}

// ---------------------------------------------------------------------------------------------
// Alignement sur le contrat corrigé (WP101, 63a1d8e) : jeu fermé, révision absente, API ajoutées
// ---------------------------------------------------------------------------------------------

/// Jeu de B01 réduit à `example-biblio` : il importe `example-biblio-types`, absent du jeu, donc **pas fermé**.
fn set_not_closed() -> ModuleSet {
    let mut entry = set_simple().entries()[0].clone();
    entry.deviations.clear();
    ModuleSet::from_entries(vec![entry]).expected()
}

/// Jeu avec un module importé sans révision (`example-biblio-bare` n'a pas d'énoncé `revision`).
fn set_import_without_revision() -> ModuleSet {
    let mut bare = ModuleEntry::new_value("ex-biblio-nu", None, Conformance::ImportOnly);
    bare.namespace = Some("urn:ex:biblio-nu".to_owned());
    let mut uses =
        ModuleEntry::new_value("ex-biblio-uses", Some("2024-06-01"), Conformance::Implemented);
    uses.namespace = Some("urn:ex:biblio-uses".to_owned());
    ModuleSet::from_entries(vec![uses, bare]).expected()
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_context_library_always_has_context_fingerprint() {
    for set in [set_simple(), set_not_closed(), set_with_option_b()] {
        let ctx = compile(&set);
        assert_eq!(ctx.library().fingerprint(), ctx.fingerprint());
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_non_closed_set_has_other_fingerprint_than_context() {
    let set = set_not_closed();
    let ctx = compile(&set);
    // `example-biblio-types` vient de la fermeture de la source, hors jeu : le contexte le liste.
    assert!(ctx.module("ex-biblio-types").is_some());
    assert_ne!(set.fingerprint(), ctx.fingerprint());
    assert_eq!(ctx.library().fingerprint(), ctx.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn b25_closed_set_has_its_context_fingerprint() {
    for set in [set_simple(), set_with_option_b()] {
        let ctx = compile(&set);
        assert_eq!(set.fingerprint(), ctx.fingerprint());
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_import_without_revision_writes_empty_revision() {
    let set = set_import_without_revision();
    let ctx = compile(&set);
    let xml = ctx.xml_library();
    let position = xml.find("<name>ex-biblio-nu</name>").expected();
    let start = xml[..position].rfind("<import-only-module>").expected();
    let end = position + xml[position..].find("</import-only-module>").expected();
    assert!(
        xml[start..end].contains("<revision/>"),
        "révision vide attendue pour l'import-only-module : {xml}"
    );
    let reread = ModuleSet::from_library_xml(xml.as_bytes(), RUNNING).expected();
    assert_eq!(reread, ctx.library());
    let bare = reread
        .entries()
        .iter()
        .find(|e| e.name == "ex-biblio-nu")
        .expected();
    assert_eq!(bare.revision, None);
    assert_eq!(bare.conformance, Conformance::ImportOnly);
    let uses = reread
        .entries()
        .iter()
        .find(|e| e.name == "ex-biblio-uses")
        .expected();
    assert_eq!(uses.revision.as_deref(), Some("2024-06-01"));
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_closed_set_with_import_without_revision() {
    let set = set_import_without_revision();
    let ctx = compile(&set);
    assert!(exists(&ctx, "/ex-biblio-uses:racine-uses/valeur"));
    assert!(!ctx.module("ex-biblio-nu").expected().implemented);
    assert_eq!(set.fingerprint(), ctx.fingerprint());
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_empty_revision_normalized_to_absent() {
    let set = ModuleSet::from_entries(vec![ModuleEntry::new_value(
        "ex-m",
        Some(""),
        Conformance::ImportOnly,
    )])
    .expected();
    assert_eq!(set.entries()[0].revision, None);
}

// exigence: BRIEF-TEST-3
#[test]
fn b26_invalid_identifiers_refused() {
    for (name, revision) in [
        ("ex m", Some("2024-01-01")),
        ("1ex", Some("2024-01-01")),
        ("ex-m", Some("2024-13-45x")),
        ("ex-m", Some("24-01-01")),
    ] {
        let e = failure(ModuleSet::from_entries(vec![ModuleEntry::new_value(
            name,
            revision,
            Conformance::Implemented,
        )]));
        assert!(
            matches!(e, YangError::InvalidLibrary { .. }),
            "{name:?} {revision:?} : {e:?}"
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_define_features_keeps_identifier_and_format() {
    let mut set = set_simple();
    set.define_features("ex-biblio", None, &["option-b", "option-a", "option-b"])
        .expected();
    assert_eq!(
        set.entries()[0].features,
        text(&["option-a", "option-b"])
    );
    assert_eq!(set.entries()[1], expected_simple_entries()[1]);
    assert_eq!(set.entries()[2], expected_simple_entries()[2]);
    assert_eq!(set.identifier_content(), Some("c-001"));
    assert_eq!(set.format_source(), Some(LibraryFormat::Rfc8525));
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_define_features_acts_on_compilation() {
    let mut set = set_simple();
    set.define_features("ex-biblio", Some("2024-04-01"), &["option-b"])
        .expected();
    let ctx = compile(&set);
    assert!(!exists(&ctx, "/ex-biblio:racine/noeud-a"));
    assert!(exists(&ctx, "/ex-biblio:racine/noeud-b"));
    set.define_features("ex-biblio", None, &[])
        .expected();
    assert!(set.entries()[0].features.is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn b27_define_features_errors_leave_set_unchanged() {
    let mut set = set_simple();
    let prior = set.clone();

    let e = failure(set.define_features("ex-absent", None, &["x"]));
    assert_eq!(
        e,
        YangError::ModuleMissing {
            name: "ex-absent".to_owned(),
            revision: None,
        }
    );
    let e = failure(set.define_features("ex-biblio", Some("2000-01-01"), &["x"]));
    assert_eq!(
        e,
        YangError::ModuleMissing {
            name: "ex-biblio".to_owned(),
            revision: Some("2000-01-01".to_owned()),
        }
    );
    // Entrée `ImportOnly` : liste non vide refusée.
    let e = failure(set.define_features("ex-biblio-types", None, &["x"]));
    assert!(
        matches!(e, YangError::InvalidLibrary { .. }),
        "{e:?}"
    );
    // Nom de fonctionnalité invalide.
    let e = failure(set.define_features("ex-biblio", None, &["pas valide"]));
    assert!(
        matches!(e, YangError::InvalidLibrary { .. }),
        "{e:?}"
    );
    assert_eq!(set, prior);
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn b27_define_features_absent_revision_designates_implemented() {
    let mut set = ModuleSet::from_entries(vec![
        ModuleEntry::new_value("ex-m", Some("2024-01-01"), Conformance::ImportOnly),
        ModuleEntry::new_value("ex-m", Some("2024-02-02"), Conformance::Implemented),
    ])
    .expected();
    set.define_features("ex-m", None, &["f"]).expected();
    assert!(set.entries()[0].features.is_empty());
    assert_eq!(set.entries()[1].features, text(&["f"]));

    // Deux candidates et aucune implémentée : ambigu.
    let mut ambiguous = ModuleSet::from_entries(vec![
        ModuleEntry::new_value("ex-m", Some("2024-01-01"), Conformance::ImportOnly),
        ModuleEntry::new_value("ex-m", Some("2024-02-02"), Conformance::ImportOnly),
    ])
    .expected();
    let prior = ambiguous.clone();
    let e = failure(ambiguous.define_features("ex-m", None, &[]));
    assert!(
        matches!(e, YangError::InvalidLibrary { .. }),
        "{e:?}"
    );
    assert_eq!(ambiguous, prior);
}

// exigence: BRIEF-TEST-3
#[test]
fn b28_modules_by_reference() {
    let ctx = compile(&set_simple());
    assert_eq!(ctx.modules_ref(), ctx.modules().as_slice());
    assert_eq!(ctx.modules_ref().len(), 3);
    for m in ctx.modules_ref() {
        assert_eq!(ctx.module_ref(&m.name), Some(m));
        assert_eq!(ctx.module(&m.name).as_ref(), Some(m));
    }
    assert_eq!(ctx.module_ref("ex-absent"), None);
}
