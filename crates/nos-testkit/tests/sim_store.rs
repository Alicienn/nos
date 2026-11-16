//! Locked acceptance tests (WP015T): XML, selector, light schema, RPC errors,
//! subtree filter and store of the NETCONF simulator (without network).
//!
//! Written against the public signatures of the `contrats/nos-testkit/testkit.md` contract
//! (§13 prevails). Reading convention: a test says "error" only if it specifies the
//! `error-tag`; data is compared by its values, never by its order
//! when the contract does not fix the order.

// Requirements not applicable to this file (the others are declared in sim_netconf.rs):
// exigence-na: RFC6241-7.5-MUST-3 the simulator has neither SNMP access nor CLI access
// exigence-na: RFC6241-7.9-MUST-1 no :confirmed-commit in J0 (capability not announced)

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_testkit::sim_store::{
    XmlAttribute, LightPath, Datastore, ListDefinition, RpcError, SchemaError, XmlError,
    SubtreeFilter, SimulatedStore, NS_NETCONF_BASE, NodeXml, OperationDefault, OperationEdition,
    ErrorOption, LightSchema, Selector, Severity, CopySource, TagError, ErrorType,
};
use proptest::prelude::*;

/// Namespace of the test data.
const NS_IF: &str = "urn:nosopensource:test:if";

#[cfg(test)]
mod help {
    use super::*;

    pub const INTERFACES_XML: &str = "<interfaces xmlns=\"urn:nosopensource:test:if\">\
<interface><name>e1</name><mtu>1500</mtu><description>un</description></interface>\
<interface><name>e2</name><mtu>9000</mtu><description>deux</description></interface>\
</interfaces>";

    pub const SYSTEM_XML: &str =
        "<systeme xmlns=\"urn:nosopensource:test:if\"><dns>1.1.1.1</dns></systeme>";

    /// `<data>` contenant `content`.
    pub fn data_xml(content: &str) -> NodeXml {
        NodeXml::parse(&format!(
            "<data xmlns=\"{NS_NETCONF_BASE}\">{content}</data>"
        ))
        .unwrap()
    }

    /// Initial configuration: two interfaces and a system with a DNS.
    pub fn config_initial() -> NodeXml {
        data_xml(&format!("{INTERFACES_XML}{SYSTEM_XML}"))
    }

    /// `<config>` containing `content`; the prefix `nc` designates the base namespace.
    pub fn config_edit(content: &str) -> NodeXml {
        NodeXml::parse(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{content}</config>"
        ))
        .unwrap()
    }

    /// `<config>` with entries of the `interface` list.
    pub fn interfaces_edit(entries: &str) -> NodeXml {
        config_edit(&format!(
            "<interfaces xmlns=\"{NS_IF}\">{entries}</interfaces>"
        ))
    }

    fn path(segments: &[&str]) -> LightPath {
        LightPath {
            segments: segments
                .iter()
                .map(|s| (Some(NS_IF.to_string()), (*s).to_string()))
                .collect(),
        }
    }

    /// Light schema: the `interface` list (key `name`) and the leaf-list `dns`.
    pub fn schema() -> LightSchema {
        LightSchema {
            lists: vec![ListDefinition {
                path: path(&["interfaces", "interface"]),
                keys: vec!["name".to_string()],
            }],
            leaf_lists: vec![path(&["systeme", "dns"])],
        }
    }

    pub fn store(with_candidate: bool) -> SimulatedStore {
        SimulatedStore::new(schema(), Some(Arc::new(config_initial())), with_candidate).unwrap()
    }

    pub fn running(m: &SimulatedStore) -> NodeXml {
        m.read(Datastore::Running, None).unwrap()
    }

    pub fn candidate(m: &SimulatedStore) -> NodeXml {
        m.read(Datastore::Candidate, None).unwrap()
    }

    pub type Entries = BTreeMap<String, BTreeMap<String, String>>;

    /// Entries of the `interface` list: entry name -> (leaf name -> text).
    pub fn entries(data: &NodeXml) -> Entries {
        let mut outcome = Entries::new();
        for interfaces in data.named_children(Some(NS_IF), "interfaces") {
            for entry in interfaces.named_children(Some(NS_IF), "interface") {
                let name = entry
                    .child(Some(NS_IF), "name")
                    .and_then(|n| n.text.clone())
                    .unwrap_or_default();
                let leaves = entry
                    .children
                    .iter()
                    .map(|f| (f.name.clone(), f.text.clone().unwrap_or_default()))
                    .collect();
                assert!(outcome.insert(name, leaves).is_none(), "entrée dupliquée");
            }
        }
        outcome
    }

    /// Expected entries: (name, mtu, description).
    pub fn expected(list: &[(&str, Option<&str>, Option<&str>)]) -> Entries {
        let mut outcome = Entries::new();
        for (name, mtu, description) in list {
            let mut leaves = BTreeMap::new();
            leaves.insert("name".to_string(), (*name).to_string());
            if let Some(m) = mtu {
                leaves.insert("mtu".to_string(), (*m).to_string());
            }
            if let Some(d) = description {
                leaves.insert("description".to_string(), (*d).to_string());
            }
            outcome.insert((*name).to_string(), leaves);
        }
        outcome
    }

    /// The two starting entries.
    pub fn initial() -> Entries {
        expected(&[
            ("e1", Some("1500"), Some("un")),
            ("e2", Some("9000"), Some("deux")),
        ])
    }

    /// Sorted values of the `system/dns` leaf-list.
    pub fn dns(data: &NodeXml) -> Vec<String> {
        let mut values: Vec<String> = data
            .named_children(Some(NS_IF), "systeme")
            .iter()
            .flat_map(|s| s.named_children(Some(NS_IF), "dns"))
            .map(|d| d.text.clone().unwrap_or_default())
            .collect();
        values.sort();
        values
    }

    /// Test element in the `NS_IF` namespace.
    pub fn el(name: &str) -> NodeXml {
        NodeXml::element(Some(NS_IF), name)
    }

    /// Subtree filter whose children are `children`.
    pub fn filter(children: Vec<NodeXml>) -> SubtreeFilter {
        let mut f = NodeXml::element(Some(NS_NETCONF_BASE), "filter")
            .with_attribute(None, "type", "subtree");
        for e in children {
            f = f.with_child(e);
        }
        SubtreeFilter::parse(&f).unwrap()
    }

    /// Descendants (at any level) carrying this local name.
    pub fn descendants<'a>(n: &'a NodeXml, name: &str, output: &mut Vec<&'a NodeXml>) {
        for e in &n.children {
            if e.name == name {
                output.push(e);
            }
            descendants(e, name, output);
        }
    }

    /// Adds `e8` (name, mtu, description) to `ds` under the name of `session`.
    pub fn add_e8(m: &mut SimulatedStore, session: u32, ds: Datastore) {
        m.edit(
            session,
            ds,
            &interfaces_edit(
                "<interface><name>e8</name><mtu>800</mtu><description>huit</description></interface>",
            ),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap();
    }

    /// Checks that a single error has this `error-tag`.
    pub fn single_tag(errors: &[RpcError], tag: TagError) {
        assert_eq!(errors.len(), 1, "une seule erreur attendue");
        assert_eq!(errors[0].tag, tag);
    }
}
use help::*;

// ---------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn xml_chainable_builders() {
    let n = NodeXml::element(Some("urn:x"), "a")
        .with_text("t")
        .with_attribute(None, "k", "v")
        .with_child(NodeXml::element(None, "b"))
        .with_child(NodeXml::element(None, "b").with_text("2"))
        .with_child(NodeXml::element(Some("urn:y"), "b"));
    assert_eq!(n.namespace_names.as_deref(), Some("urn:x"));
    assert_eq!(n.name, "a");
    assert_eq!(n.text.as_deref(), Some("t"));
    assert_eq!(
        n.attributes,
        vec![XmlAttribute {
            namespace_names: None,
            name: "k".to_string(),
            value: "v".to_string()
        }]
    );
    assert_eq!(n.children.len(), 3);
    // `child` returns the first; `named_children` returns all the homonyms of the same namespace.
    assert_eq!(n.child(None, "b"), Some(&n.children[0]));
    assert_eq!(n.named_children(None, "b").len(), 2);
    assert_eq!(n.named_children(Some("urn:y"), "b").len(), 1);
    assert!(n.child(Some("urn:x"), "b").is_none());
    assert!(n.named_children(None, "absent").is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_namespaces_resolved() {
    let a = NodeXml::parse("<a xmlns=\"urn:x\"><p:b xmlns:p=\"urn:y\"/></a>").unwrap();
    assert_eq!(a.namespace_names.as_deref(), Some("urn:x"));
    assert_eq!(a.name, "a");
    assert!(
        a.attributes.is_empty(),
        "les déclarations xmlns ne sont pas des attributs"
    );
    assert_eq!(a.children.len(), 1);
    assert_eq!(a.children[0].namespace_names.as_deref(), Some("urn:y"));
    assert_eq!(a.children[0].name, "b");
    assert!(a.child(Some("urn:y"), "b").is_some());
    assert!(a.child(Some("urn:x"), "b").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_different_prefixes_same_tree() {
    let one = NodeXml::parse("<p:a xmlns:p=\"urn:x\"><p:b>1</p:b></p:a>").unwrap();
    let two = NodeXml::parse("<a xmlns=\"urn:x\"><b>1</b></a>").unwrap();
    assert_eq!(one, two);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_attributes_and_entities() {
    let a =
        NodeXml::parse("<a xmlns:p=\"urn:y\" p:k=\"v\" l=\"1&amp;2\">t &lt; u</a>").unwrap();
    // The order of attributes is not fixed by the contract: we sort by name.
    let mut attributes = a.attributes.clone();
    attributes.sort_by(|x, y| x.name.cmp(&y.name));
    assert_eq!(
        attributes,
        vec![
            XmlAttribute {
                namespace_names: Some("urn:y".to_string()),
                name: "k".to_string(),
                value: "v".to_string()
            },
            XmlAttribute {
                namespace_names: None,
                name: "l".to_string(),
                value: "1&2".to_string()
            },
        ]
    );
    assert_eq!(a.text.as_deref(), Some("t < u"));
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_declaration_comments_cdata_and_blanks() {
    let a = NodeXml::parse(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- un commentaire -->\n<a>\n  <b> x </b>\n  <c><![CDATA[<y>]]></c>\n  <d/>\n</a>\n",
    )
    .unwrap();
    assert_eq!(a.name, "a");
    assert_eq!(a.text, None, "les nœuds de texte blancs sont supprimés");
    assert_eq!(a.children.len(), 3);
    assert_eq!(
        a.children[0].text.as_deref(),
        Some(" x "),
        "texte des feuilles conservé tel quel"
    );
    assert_eq!(
        a.children[1].text.as_deref(),
        Some("<y>"),
        "CDATA devient du texte"
    );
    assert_eq!(a.children[2].text, None);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_unknown_prefix() {
    assert_eq!(
        NodeXml::parse("<p:a/>"),
        Err(XmlError::UnknownPrefix {
            path_prefix: "p".to_string()
        })
    );
}

// exigence: RFC6241-3.2-MUST-1
#[test]
fn xml_dtd_refused() {
    // RFC 6241 §3.2: no document type declaration in NETCONF content.
    let doc = "<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>";
    assert_eq!(NodeXml::parse(doc), Err(XmlError::ForbiddenDtd));
    let with_declaration = "<?xml version=\"1.0\"?><!DOCTYPE a><a/>";
    assert_eq!(
        NodeXml::parse(with_declaration),
        Err(XmlError::ForbiddenDtd)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_multiple_root() {
    assert_eq!(
        NodeXml::parse("<a/><b/>"),
        Err(XmlError::MultipleRoots)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_empty() {
    assert_eq!(NodeXml::parse(""), Err(XmlError::Empty));
    assert_eq!(NodeXml::parse("  \n "), Err(XmlError::Empty));
    assert_eq!(
        NodeXml::parse("<?xml version=\"1.0\"?><!-- rien -->"),
        Err(XmlError::Empty)
    );
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_syntax() {
    for bad in ["<a><b></a>", "<a", "<a></b>", "<a attr=1/>"] {
        assert!(
            matches!(NodeXml::parse(bad), Err(XmlError::Syntax { .. })),
            "devrait être une erreur de syntaxe : {bad}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_serialization_one_line_deterministic() {
    let n = NodeXml::parse("<a xmlns=\"urn:x\" k=\"v\"><b>1</b><c/></a>").unwrap();
    let first = n.serialize();
    assert_eq!(first, n.serialize());
    assert!(!first.contains('\n'));
    assert!(first.contains("<b>1</b>"));
    assert_eq!(NodeXml::parse(&first).unwrap(), n);
}

// exigence: BRIEF-BANC-2
#[test]
fn xml_indented_lines() {
    // A container takes two lines (opening, closing), a leaf only one:
    // a and b are containers, c and d are leaves, so 2 + 2 + 1 + 1 = 6 lines
    // (see the a > b example of the contract: 3 lines).
    let n = NodeXml::parse("<a><b><c>1</c><d>2</d></b></a>").unwrap();
    let text = n.serialize_indented();
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    assert_eq!(
        lines,
        vec!["<a>", "<b>", "<c>1</c>", "<d>2</d>", "</b>", "</a>"]
    );
    assert_eq!(text.lines().count(), 6);
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_xml_aller_retour(n in tree()) {
        // exigence: BRIEF-BANC-2
        let reparse = NodeXml::parse(&n.serialize());
        prop_assert_eq!(reparse, Ok(n.clone()));
        let indented = NodeXml::parse(&n.serialize_indented());
        prop_assert_eq!(indented, Ok(n));
    }
}

fn ns_random() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("urn:essai:un".to_string()),
        Just("urn:essai:deux".to_string())
    ]
}

fn random_name() -> impl Strategy<Value = String> {
    "[a-wyz][a-z]{0,3}"
}

fn random_text() -> impl Strategy<Value = String> {
    // At least one non-blank character; possible edge spaces; no control character.
    "[a-zé0-9<>& ]{0,3}[a-zé0-9<>&]{1,6}[a-zé0-9<>& ]{0,3}"
}

fn leaf_random() -> impl Strategy<Value = NodeXml> {
    (
        ns_random(),
        random_name(),
        proptest::option::of(random_text()),
        proptest::option::of(("[a-wyz][a-z]{0,2}", "[a-z0-9<>& ]{1,5}")),
    )
        .prop_map(|(ns, name, text, attribute)| {
            let mut n = NodeXml::element(Some(&ns), &name);
            if let Some((a, v)) = attribute {
                n = n.with_attribute(None, &a, &v);
            }
            if let Some(t) = text {
                n = n.with_text(&t);
            }
            n
        })
}

/// Trees of depth at most 4, with 0 to 5 children per node, with two namespaces.
fn tree() -> impl Strategy<Value = NodeXml> {
    leaf_random().prop_recursive(4, 40, 5, |inner| {
        (
            ns_random(),
            random_name(),
            proptest::collection::vec(inner, 0..=5),
        )
            .prop_map(|(ns, name, children)| {
                let mut n = NodeXml::element(Some(&ns), &name);
                for e in children {
                    n = n.with_child(e);
                }
                n
            })
    })
}

// ---------------------------------------------------------------------------
// Selector and light schema
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn selector_predicate() {
    let data = config_initial();
    let s = Selector::parse("/interfaces/interface[name='e1']/mtu").unwrap();
    assert_eq!(s.steps.len(), 3);
    assert_eq!(s.steps[0].name, "interfaces");
    assert_eq!(s.steps[0].predicate, None);
    assert_eq!(
        s.steps[1].predicate,
        Some(("name".to_string(), "e1".to_string()))
    );
    let found_all = s.select(&data);
    assert_eq!(found_all.len(), 1);
    assert_eq!(found_all[0].name, "mtu");
    assert_eq!(found_all[0].text.as_deref(), Some("1500"));

    // Without predicate: the two interfaces, in document order.
    let all_of_them = Selector::parse("/interfaces/interface/name")
        .unwrap()
        .select(&data);
    let names: Vec<_> = all_of_them.iter().map(|n| n.text.clone().unwrap()).collect();
    assert_eq!(names, vec!["e1".to_string(), "e2".to_string()]);

    // No match.
    let none_one = Selector::parse("/interfaces/interface[name='e9']/mtu")
        .unwrap()
        .select(&data);
    assert!(none_one.is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn selector_does_not_name_root() {
    // The first step designates a child of the provided root (contract §9 and §13).
    let data = config_initial();
    let with_root = Selector::parse("/data/interfaces/interface/mtu")
        .unwrap()
        .select(&data);
    assert!(with_root.is_empty());
    let without_root = Selector::parse("/interfaces/interface/mtu")
        .unwrap()
        .select(&data);
    assert_eq!(without_root.len(), 2);
}

// exigence: BRIEF-BANC-2
#[test]
fn selector_syntax_invalid() {
    for bad in ["interfaces", "/a[b=c]", "/a[b='c'", "", "/a//b"] {
        assert!(
            matches!(Selector::parse(bad), Err(XmlError::Syntax { .. })),
            "devrait être refusé : {bad:?}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn light_path_parse() {
    let c = LightPath::parse("/{urn:x}a/{urn:x}b").unwrap();
    assert_eq!(
        c.segments,
        vec![
            (Some("urn:x".to_string()), "a".to_string()),
            (Some("urn:x".to_string()), "b".to_string())
        ]
    );
    for bad in ["a/b", "/{urn:x", "/{urn:x}"] {
        assert!(
            matches!(
                LightPath::parse(bad),
                Err(SchemaError::Path { ref path, .. }) if path == bad
            ),
            "devrait être refusé : {bad:?}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn schema_light_yaml() {
    let text = "lists:\n  - path: /{urn:x}a/{urn:x}b\n    keys: [name, id]\nleaf_lists:\n  - /{urn:x}a/{urn:x}dns\n";
    let schema = LightSchema::from_yaml(text).unwrap();
    assert_eq!(schema.lists.len(), 1);
    assert_eq!(schema.leaf_lists.len(), 1);
    let list = LightPath::parse("/{urn:x}a/{urn:x}b").unwrap();
    let leaves = LightPath::parse("/{urn:x}a/{urn:x}dns").unwrap();
    let other = LightPath::parse("/{urn:x}a/{urn:x}c").unwrap();
    assert_eq!(
        schema.keys_of(&list),
        Some(&["name".to_string(), "id".to_string()][..])
    );
    assert_eq!(schema.keys_of(&other), None);
    assert_eq!(schema.keys_of(&leaves), None);
    assert!(schema.is_leaf_list(&leaves));
    assert!(!schema.is_leaf_list(&list));
    assert!(!schema.is_leaf_list(&other));

    // Malformed path: the error carries the path as written.
    let bad = "lists:\n  - path: pas-un-chemin\n    keys: [name]\n";
    assert!(matches!(
        LightSchema::from_yaml(bad),
        Err(SchemaError::Path { ref path, .. }) if path == "pas-un-chemin"
    ));
    // Invalid YAML.
    assert!(matches!(
        LightSchema::from_yaml("lists: [: :"),
        Err(SchemaError::Yaml { .. })
    ));
}

// exigence: BRIEF-BANC-2
#[test]
fn schema_light_empty() {
    let v = LightSchema::empty();
    assert!(v.lists.is_empty());
    assert!(v.leaf_lists.is_empty());
    let path = LightPath::parse("/{urn:x}a").unwrap();
    assert_eq!(v.keys_of(&path), None);
    assert!(!v.is_leaf_list(&path));
}

// ---------------------------------------------------------------------------
// RPC errors
// ---------------------------------------------------------------------------

fn complete_error() -> RpcError {
    RpcError {
        error_type: ErrorType::Application,
        tag: TagError::LockDenied,
        severity: Severity::Error,
        app_tag: Some("mon-app-tag".to_string()),
        path: Some("/interfaces/interface[name='e1']".to_string()),
        message: Some("verrou tenu < par & autrui".to_string()),
        info: vec![NodeXml::element(Some(NS_NETCONF_BASE), "session-id").with_text("3")],
    }
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn rpc_error_round_trip() {
    let e = complete_error();
    let xml = e.to_xml();
    assert_eq!(xml.name, "rpc-error");
    assert_eq!(xml.namespace_names.as_deref(), Some(NS_NETCONF_BASE));
    let text = |name: &str| {
        xml.child(Some(NS_NETCONF_BASE), name)
            .and_then(|n| n.text.clone())
    };
    assert_eq!(text("error-type").as_deref(), Some("application"));
    assert_eq!(text("error-tag").as_deref(), Some(e.tag.as_text()));
    assert_eq!(text("error-tag").as_deref(), Some("lock-denied"));
    assert_eq!(text("error-severity").as_deref(), Some("error"));
    assert_eq!(text("error-app-tag").as_deref(), Some("mon-app-tag"));
    assert_eq!(
        text("error-path").as_deref(),
        Some("/interfaces/interface[name='e1']")
    );
    assert_eq!(
        text("error-message").as_deref(),
        Some("verrou tenu < par & autrui")
    );
    let info = xml.child(Some(NS_NETCONF_BASE), "error-info").unwrap();
    assert_eq!(info.children.len(), 1);
    assert_eq!(info.children[0].name, "session-id");
    assert_eq!(info.children[0].text.as_deref(), Some("3"));

    assert_eq!(RpcError::from_xml(&xml), Ok(e.clone()));
    // After a pass through the text.
    let reread = NodeXml::parse(&xml.serialize()).unwrap();
    assert_eq!(RpcError::from_xml(&reread), Ok(e));
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn rpc_error_minimal_and_severities() {
    for (error_type, type_text) in [
        (ErrorType::Transport, "transport"),
        (ErrorType::Rpc, "rpc"),
        (ErrorType::Protocol, "protocol"),
        (ErrorType::Application, "application"),
    ] {
        for (severity, texte_sev) in [(Severity::Error, "error"), (Severity::Warning, "warning")] {
            let e = RpcError {
                error_type,
                tag: TagError::DataMissing,
                severity,
                app_tag: None,
                path: None,
                message: None,
                info: vec![],
            };
            let xml = e.to_xml();
            let read = |name: &str| {
                xml.child(Some(NS_NETCONF_BASE), name)
                    .and_then(|n| n.text.clone())
            };
            assert_eq!(read("error-type").as_deref(), Some(type_text));
            assert_eq!(read("error-severity").as_deref(), Some(texte_sev));
            assert_eq!(read("error-tag").as_deref(), Some("data-missing"));
            assert!(xml.child(Some(NS_NETCONF_BASE), "error-app-tag").is_none());
            assert!(xml.child(Some(NS_NETCONF_BASE), "error-path").is_none());
            assert!(xml.child(Some(NS_NETCONF_BASE), "error-message").is_none());
            assert_eq!(RpcError::from_xml(&xml), Ok(e));
        }
    }
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn rpc_error_invalid_field() {
    let element =
        |name: &str, text: &str| NodeXml::element(Some(NS_NETCONF_BASE), name).with_text(text);
    // Missing error-tag.
    let without_tag = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "protocol"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&without_tag),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-tag"
    ));
    // Unknown error-tag.
    let unknown_tag = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "protocol"))
        .with_child(element("error-tag", "pas-un-tag"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&unknown_tag),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-tag"
    ));
    // Unknown error-type.
    let unknown_type = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "autre"))
        .with_child(element("error-tag", "in-use"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&unknown_type),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-type"
    ));
    // Missing error-severity.
    let without_severity = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "protocol"))
        .with_child(element("error-tag", "in-use"));
    assert!(matches!(
        RpcError::from_xml(&without_severity),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-severity"
    ));
}

// exigence: RFC6241-4.3-MUST-1
#[test]
fn text_tag_annex_a() {
    let all = [
        (TagError::InUse, "in-use"),
        (TagError::InvalidValue, "invalid-value"),
        (TagError::TooBig, "too-big"),
        (TagError::MissingAttribute, "missing-attribute"),
        (TagError::BadAttribute, "bad-attribute"),
        (TagError::UnknownAttribute, "unknown-attribute"),
        (TagError::MissingElement, "missing-element"),
        (TagError::BadElement, "bad-element"),
        (TagError::UnknownElement, "unknown-element"),
        (TagError::UnknownNamespace, "unknown-namespace"),
        (TagError::AccessDenied, "access-denied"),
        (TagError::LockDenied, "lock-denied"),
        (TagError::ResourceDenied, "resource-denied"),
        (TagError::RollbackFailed, "rollback-failed"),
        (TagError::DataExists, "data-exists"),
        (TagError::DataMissing, "data-missing"),
        (TagError::OperationNotSupported, "operation-not-supported"),
        (TagError::OperationFailed, "operation-failed"),
        (TagError::PartialOperation, "partial-operation"),
        (TagError::MalformedMessage, "malformed-message"),
    ];
    for (tag, text) in all {
        assert_eq!(tag.as_text(), text);
        assert_eq!(TagError::from_text(text), Some(tag));
    }
    assert_eq!(TagError::from_text("In-Use"), None);
    assert_eq!(TagError::from_text(""), None);
    assert_eq!(TagError::from_text("pas-un-tag"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn operation_edition_texts() {
    // RFC 6241 §7.2, operation attribute
    assert_eq!(OperationEdition::Merge.as_text(), "merge");
    assert_eq!(OperationEdition::Replace.as_text(), "replace");
    assert_eq!(OperationEdition::Create.as_text(), "create");
    assert_eq!(OperationEdition::Delete.as_text(), "delete");
    assert_eq!(OperationEdition::Remove.as_text(), "remove");
}

// ---------------------------------------------------------------------------
// Subtree filter (RFC 6241 §6)
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn filter_absent() {
    // RFC 6241 §7.1 and §6.4.1: without a filter, the whole configuration.
    let m = store(true);
    let everything = m.read(Datastore::Running, None).unwrap();
    assert_eq!(everything, config_initial());
    assert_eq!(everything.name, "data");
    assert_eq!(entries(&everything), initial());
    assert_eq!(dns(&everything), vec!["1.1.1.1".to_string()]);
}

// exigence: RFC6241-6.2.1-MUST-1
#[test]
fn filter_empty() {
    // RFC 6241 §6.4.2: an empty filter selects nothing.
    let filter = filter(vec![]);
    let outcome = filter.apply(&config_initial());
    assert_eq!(outcome.name, "data");
    assert!(outcome.children.is_empty());
    assert!(outcome.text.is_none());
    let m = store(true);
    let lu = m.read(Datastore::Running, Some(&filter)).unwrap();
    assert_eq!(lu.name, "data");
    assert!(lu.children.is_empty());
}

// exigence: RFC6241-6.2.1-MUST-1
#[test]
fn filter_namespace() {
    // An element of a namespace absent from the configuration selects nothing.
    let other = NodeXml::element(Some("urn:autre"), "interfaces");
    let outcome = filter(vec![other]).apply(&config_initial());
    assert_eq!(outcome.name, "data");
    assert!(outcome.children.is_empty());
}

// exigence: RFC6241-6.2.1-MUST-2
#[test]
fn filter_item_without_namespace() {
    // An element of the filter without namespace is evaluated in all the namespaces
    // that the server knows.
    let without_ns = NodeXml::element(None, "interfaces");
    let outcome = filter(vec![without_ns]).apply(&config_initial());
    assert_eq!(entries(&outcome), initial());
    assert!(dns(&outcome).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filter_container() {
    // RFC 6241 §6.2.3: a container node alone selects its whole subtree.
    let data = config_initial();
    let outcome = filter(vec![el("interfaces")]).apply(&data);
    assert_eq!(outcome.name, "data");
    assert_eq!(outcome.children.len(), 1);
    assert_eq!(outcome.children[0], data.children[0]);
    assert_eq!(entries(&outcome), initial());
    assert!(outcome.child(Some(NS_IF), "systeme").is_none());
}

// exigence: BRIEF-BANC-2
#[test]
fn filter_selection() {
    // RFC 6241 §6.2.4: a selection node selects only its homonyms.
    let f = filter(vec![
        el("interfaces").with_child(el("interface").with_child(el("name"))),
    ]);
    let outcome = f.apply(&config_initial());
    assert_eq!(
        entries(&outcome),
        expected(&[("e1", None, None), ("e2", None, None)])
    );
    assert!(outcome.child(Some(NS_IF), "systeme").is_none());
}

// exigence: RFC6241-6.2.5-MUST-1, RFC6241-6.2.5-MUST-2
#[test]
fn filter_content() {
    // RFC 6241 §6.4.5: a content match selects the entire entry, not the others.
    let f =
        filter(vec![el("interfaces").with_child(
            el("interface").with_child(el("name").with_text("e1")),
        )]);
    let outcome = f.apply(&config_initial());
    assert_eq!(
        entries(&outcome),
        expected(&[("e1", Some("1500"), Some("un"))])
    );
    // No match: no entry.
    let f =
        filter(vec![el("interfaces").with_child(
            el("interface").with_child(el("name").with_text("e9")),
        )]);
    let empty = f.apply(&config_initial());
    assert!(entries(&empty).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filter_content_and_selection() {
    // RFC 6241 §6.4.6: with a content node and a selection node, the selected entry
    // shows the requested key and leaves, not the others.
    let f = filter(vec![
        el("interfaces").with_child(
            el("interface")
                .with_child(el("name").with_text("e1"))
                .with_child(el("mtu")),
        ),
    ]);
    let outcome = f.apply(&config_initial());
    assert_eq!(entries(&outcome), expected(&[("e1", Some("1500"), None)]));
}

// exigence: RFC6241-6.2.2-MUST-1
#[test]
fn filter_attribute() {
    // RFC 6241 §6.2.2 and §6.4.8: only the elements whose attribute has the requested value.
    let data = NodeXml::parse(&format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\" xmlns:t=\"{NS_IF}\"><t:top>\
<t:user t:groupe=\"admin\"><t:name>a</t:name></t:user>\
<t:user t:groupe=\"invite\"><t:name>b</t:name></t:user>\
</t:top></data>"
    ))
    .unwrap();
    let request = |value: &str| {
        filter(vec![el("top").with_child(el("user").with_attribute(
            Some(NS_IF),
            "groupe",
            value,
        ))])
        .apply(&data)
    };
    let admin = request("admin");
    let top = admin.child(Some(NS_IF), "top").unwrap();
    let users = top.named_children(Some(NS_IF), "user");
    assert_eq!(users.len(), 1);
    assert_eq!(
        users[0]
            .child(Some(NS_IF), "name")
            .unwrap()
            .text
            .as_deref(),
        Some("a")
    );
    assert_eq!(
        users[0].attributes,
        vec![XmlAttribute {
            namespace_names: Some(NS_IF.to_string()),
            name: "groupe".to_string(),
            value: "admin".to_string()
        }]
    );
    let unknown = request("inconnu");
    let mut found_all = Vec::new();
    descendants(&unknown, "user", &mut found_all);
    assert!(found_all.is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filter_multiple_subtrees() {
    // RFC 6241 §6.4.7: several requested subtrees, all returned.
    let f = filter(vec![
        el("interfaces").with_child(el("interface").with_child(el("name").with_text("e2"))),
        el("systeme"),
    ]);
    let outcome = f.apply(&config_initial());
    assert_eq!(
        entries(&outcome),
        expected(&[("e2", Some("9000"), Some("deux"))])
    );
    assert_eq!(dns(&outcome), vec!["1.1.1.1".to_string()]);
}

// ---------------------------------------------------------------------------
// Store: creation
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn store_invalid_root() {
    // Contract §13: the root of the initial configuration must be <data>.
    let bad_value = Arc::new(config_edit(INTERFACES_XML));
    let error = SimulatedStore::new(schema(), Some(bad_value), true).unwrap_err();
    assert_eq!(error.tag, TagError::BadElement);
    assert_eq!(error.error_type, ErrorType::Protocol);
}

// exigence: BRIEF-BANC-2
#[test]
fn store_without_initial_config() {
    let m = SimulatedStore::new(LightSchema::empty(), None, true).unwrap();
    let data = running(&m);
    assert_eq!(data.name, "data");
    assert!(data.children.is_empty());
    assert_eq!(candidate(&m), data);
    assert!(!m.candidate_modified());
}

// exigence: BRIEF-BANC-2
#[test]
fn datastore_absent() {
    // Contract: an absent datastore answers operation-not-supported everywhere.
    let mut m = store(false);
    assert!(!m.owns_candidate());
    assert!(store(true).owns_candidate());
    let error = m.read(Datastore::Candidate, None).unwrap_err();
    assert_eq!(error.tag, TagError::OperationNotSupported);
    let errors = m
        .edit(
            1,
            Datastore::Candidate,
            &interfaces_edit("<interface><name>e8</name></interface>"),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::OperationNotSupported);
    let error = m
        .do_copy(
            1,
            Datastore::Candidate,
            CopySource::Datastore(Datastore::Running),
        )
        .unwrap_err();
    assert_eq!(error.tag, TagError::OperationNotSupported);
    let error = m.acquire_lock(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(error.tag, TagError::OperationNotSupported);
    let error = m.validate_candidate_datastore(1).unwrap_err();
    assert_eq!(error.tag, TagError::OperationNotSupported);
    // No error possible: empty <data/>, 0 rows, no holder, no change.
    let empty = m.snapshot(Datastore::Candidate);
    assert_eq!(empty.name, "data");
    assert!(empty.children.is_empty());
    assert_eq!(m.line_count(Datastore::Candidate), 0);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    assert!(!m.candidate_modified());
    m.abandon_candidate(1);
    // running is intact.
    assert_eq!(running(&m), config_initial());
}

// ---------------------------------------------------------------------------
// Store: edit-config
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
#[test]
fn edit_merge_created_and_merged() {
    // RFC 6241 §7.2, operation attribute: merge creates what is missing and merges the rest.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e3</name><mtu>1200</mtu></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e3", Some("1200"), None)]));
    assert_eq!(entries(&running(&m)), expected_1);

    // A leaf of an existing entry: replaced; the other leaves remain.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu>1400</mtu></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let mut expected_2 = expected_1;
    expected_2.extend(expected(&[("e1", Some("1400"), Some("un"))]));
    assert_eq!(entries(&running(&m)), expected_2);
    // The rest of the configuration did not change; candidate neither.
    assert_eq!(dns(&running(&m)), vec!["1.1.1.1".to_string()]);
    assert_eq!(candidate(&m), config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_replace() {
    // RFC 6241 §7.2, operation attribute: replace keeps only the content provided.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"replace\"><name>e1</name><mtu>1300</mtu></interface>",
        ),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e1", Some("1300"), None)]));
    assert_eq!(entries(&running(&m)), expected_1);
    // replace of an absent entry: it is created.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"replace\"><name>e9</name><mtu>9</mtu></interface>",
        ),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    expected_1.extend(expected(&[("e9", Some("9"), None)]));
    assert_eq!(entries(&running(&m)), expected_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_create_existing() {
    // RFC 6241 §7.2, operation attribute: create on existing data.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &interfaces_edit(
                "<interface nc:operation=\"create\"><name>e1</name><mtu>1</mtu></interface>",
            ),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataExists);
    assert_eq!(errors[0].severity, Severity::Error);
    assert_eq!(m.snapshot(Datastore::Running), prior);
    // create of an absent entry: created.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"create\"><name>e5</name></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert!(entries(&running(&m)).contains_key("e5"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_delete_absent() {
    // RFC 6241 §7.2, operation attribute: delete of absent data.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &interfaces_edit("<interface nc:operation=\"delete\"><name>e9</name></interface>"),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataMissing);
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_delete_and_remove_existing() {
    // RFC 6241 §7.2, operation attribute: delete and remove remove present data.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"delete\"><name>e1</name></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert_eq!(
        entries(&running(&m)),
        expected(&[("e2", Some("9000"), Some("deux"))])
    );
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"remove\"><name>e2</name></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert!(entries(&running(&m)).is_empty());
    assert_eq!(dns(&running(&m)), vec!["1.1.1.1".to_string()]);

    // Deletion of a leaf only.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu nc:operation=\"delete\"/></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e1", None, Some("un"))]));
    assert_eq!(entries(&running(&m)), expected_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_remove_absent() {
    // RFC 6241 §7.2, operation attribute: remove of absent data succeeds without changing anything.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface nc:operation=\"remove\"><name>e9</name></interface>"),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_default_none() {
    // RFC 6241 §7.2, default-operation none (contract §16.6): on an existing
    // location, an element without an operation attribute changes nothing.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e1</name><mtu>1</mtu></interface>"),
        OperationDefault::NoneEntry,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert_eq!(m.snapshot(Datastore::Running), prior);
    assert_eq!(entries(&running(&m)), initial());
    // On an absent location: data-missing (application type), datastore unchanged.
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &interfaces_edit("<interface><name>e7</name><mtu>7</mtu></interface>"),
            OperationDefault::NoneEntry,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataMissing);
    assert_eq!(errors[0].error_type, ErrorType::Application);
    assert_eq!(m.snapshot(Datastore::Running), prior);
    // An entry carrying an operation attribute, however, is applied.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit(
            "<interface nc:operation=\"merge\"><name>e1</name><mtu>1</mtu></interface>",
        ),
        OperationDefault::NoneEntry,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e1", Some("1"), Some("un"))]));
    assert_eq!(entries(&running(&m)), expected_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_default_replace() {
    // RFC 6241 §7.2, default-operation replace: the whole datastore is replaced.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit("<interface><name>e5</name></interface>"),
        OperationDefault::Replace,
        ErrorOption::StopOnError,
    )
    .unwrap();
    let data = running(&m);
    assert_eq!(entries(&data), expected(&[("e5", None, None)]));
    assert!(data.child(Some(NS_IF), "systeme").is_none());
}

fn two_changes(first: &str, second: &str) -> NodeXml {
    interfaces_edit(&format!("{first}{second}"))
}

const CREATE_E1: &str = "<interface nc:operation=\"create\"><name>e1</name></interface>";
const CREATE_E2: &str = "<interface nc:operation=\"create\"><name>e2</name></interface>";
const CREATE_E8: &str =
    "<interface nc:operation=\"create\"><name>e8</name><mtu>800</mtu></interface>";

// exigence: BRIEF-BANC-2
#[test]
fn edit_stop_on_error() {
    // RFC 6241 §7.2, error-option stop-on-error: the first error stops everything.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &two_changes(CREATE_E1, CREATE_E8),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataExists);
    assert_eq!(m.snapshot(Datastore::Running), prior);
    assert!(!entries(&running(&m)).contains_key("e8"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_stop_on_error_keeps_previous() {
    // Contract: stop-on-error keeps the changes already made before the error.
    let mut m = store(true);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &two_changes(CREATE_E8, CREATE_E1),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataExists);
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e8", Some("800"), None)]));
    assert_eq!(entries(&running(&m)), expected_1);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_continue_on_error() {
    // RFC 6241 §7.2, error-option continue-on-error: the rest is applied, and all
    // errors are returned.
    let mut m = store(true);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &two_changes(CREATE_E1, CREATE_E8),
            OperationDefault::Merge,
            ErrorOption::ContinueOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::DataExists);
    let mut expected_1 = initial();
    expected_1.extend(expected(&[("e8", Some("800"), None)]));
    assert_eq!(entries(&running(&m)), expected_1);

    // Two errors, one success.
    let mut m = store(true);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &interfaces_edit(&format!("{CREATE_E1}{CREATE_E2}{CREATE_E8}")),
            OperationDefault::Merge,
            ErrorOption::ContinueOnError,
        )
        .unwrap_err();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().all(|e| e.tag == TagError::DataExists));
    assert!(entries(&running(&m)).contains_key("e8"));
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_rollback_on_error() {
    // The :rollback-on-error capability is not announced in J0, but the store already
    // knows how to apply it: as soon as an error occurs, nothing is changed (even the
    // successful changes preceding it).
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &two_changes(CREATE_E8, CREATE_E1),
            OperationDefault::Merge,
            ErrorOption::RollbackOnError,
        )
        .unwrap_err();
    assert!(!errors.is_empty());
    assert_eq!(errors[0].tag, TagError::DataExists);
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_invalid_root() {
    // Contract: a root that is not <config> gives bad-element.
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            1,
            Datastore::Running,
            &config_initial(),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    assert!(!errors.is_empty());
    assert_eq!(errors[0].tag, TagError::BadElement);
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn list_leaves() {
    // A list of leaves: entries are identified by their text, without duplicates.
    let mut m = store(true);
    m.edit(
        1,
        Datastore::Running,
        &config_edit(&format!(
            "<systeme xmlns=\"{NS_IF}\"><dns>8.8.8.8</dns><dns>1.1.1.1</dns></systeme>"
        )),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert_eq!(
        dns(&running(&m)),
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
    );
    // The same merge a second time changes nothing.
    let prior = m.snapshot(Datastore::Running);
    m.edit(
        1,
        Datastore::Running,
        &config_edit(&format!(
            "<systeme xmlns=\"{NS_IF}\"><dns>8.8.8.8</dns></systeme>"
        )),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// ---------------------------------------------------------------------------
// Magasin : copy-config, delete-config
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.3-MUST-1
#[test]
fn copy_same_source_target() {
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    let error = m
        .do_copy(
            1,
            Datastore::Running,
            CopySource::Datastore(Datastore::Running),
        )
        .unwrap_err();
    assert_eq!(error.tag, TagError::InvalidValue);
    let error = m
        .do_copy(
            1,
            Datastore::Candidate,
            CopySource::Datastore(Datastore::Candidate),
        )
        .unwrap_err();
    assert_eq!(error.tag, TagError::InvalidValue);
    assert_eq!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn copy_config_to_candidate() {
    // RFC 6241 §7.3: the target takes the provided content.
    let mut m = store(true);
    let config = interfaces_edit("<interface><name>e9</name><mtu>9</mtu></interface>");
    m.do_copy(1, Datastore::Candidate, CopySource::Config(config.clone()))
        .unwrap();
    let data = candidate(&m);
    assert_eq!(data.name, "data");
    assert_eq!(data.children, config.children);
    assert_eq!(entries(&data), expected(&[("e9", Some("9"), None)]));
    assert!(m.candidate_modified());
    assert_eq!(running(&m), config_initial(), "running ne bouge pas");
}

// exigence: BRIEF-BANC-2
#[test]
fn copy_config_to_running() {
    // RFC 6241 §7.3: the whole configuration is replaced, not merged.
    let mut m = store(true);
    let config = interfaces_edit("<interface><name>e9</name><mtu>9</mtu></interface>");
    m.do_copy(1, Datastore::Running, CopySource::Config(config))
        .unwrap();
    let data = running(&m);
    assert_eq!(entries(&data), expected(&[("e9", Some("9"), None)]));
    assert!(dns(&data).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn copy_datastore_to_datastore() {
    // RFC 6241 §7.3: copy from running to candidate.
    let mut m = store(true);
    add_e8(&mut m, 1, Datastore::Running);
    assert!(
        m.candidate_modified(),
        "running a changé, candidate est restée derrière"
    );
    m.do_copy(
        1,
        Datastore::Candidate,
        CopySource::Datastore(Datastore::Running),
    )
    .unwrap();
    assert_eq!(candidate(&m), running(&m));
    assert!(entries(&candidate(&m)).contains_key("e8"));
    assert!(!m.candidate_modified());
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn copy_blocked_by_lock() {
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    let prior = m.snapshot(Datastore::Running);
    let error = m
        .do_copy(
            2,
            Datastore::Running,
            CopySource::Config(interfaces_edit("<interface><name>e9</name></interface>")),
        )
        .unwrap_err();
    assert_eq!(error.tag, TagError::InUse);
    assert_eq!(m.snapshot(Datastore::Running), prior);
    // The session holding the lock can write.
    m.do_copy(
        1,
        Datastore::Running,
        CopySource::Config(interfaces_edit("<interface><name>e9</name></interface>")),
    )
    .unwrap();
    assert_eq!(entries(&running(&m)), expected(&[("e9", None, None)]));
}

// exigence: BRIEF-BANC-2
#[test]
fn delete_running() {
    // RFC 6241 §7.4: running is not deleted.
    let mut m = store(true);
    let error = m.delete(1, Datastore::Running).unwrap_err();
    assert_eq!(error.tag, TagError::OperationNotSupported);
    assert_eq!(running(&m), config_initial());
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn delete_locked_candidate() {
    let mut m = store(true);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    let error = m.delete(2, Datastore::Candidate).unwrap_err();
    assert_eq!(error.tag, TagError::InUse);
    assert_eq!(candidate(&m), config_initial());
}

// ---------------------------------------------------------------------------
// Store: candidate
// ---------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[test]
fn candidate_commit() {
    let mut m = store(true);
    add_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modified());
    assert_eq!(
        running(&m),
        config_initial(),
        "running ne bouge pas avant le commit"
    );
    assert!(!entries(&running(&m)).contains_key("e8"));
    m.validate_candidate_datastore(1).unwrap();
    assert!(entries(&running(&m)).contains_key("e8"));
    assert_eq!(running(&m), candidate(&m));
    assert!(!m.candidate_modified());
}

// exigence: BRIEF-BANC-2
#[test]
fn candidate_discard() {
    // RFC 6241 §8.3.4.2: discard-changes resets candidate to the state of running.
    let mut m = store(true);
    add_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modified());
    m.abandon_candidate(1);
    assert_eq!(candidate(&m), running(&m));
    assert_eq!(running(&m), config_initial());
    assert!(!m.candidate_modified());
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn commit_running_locked_by_other_session() {
    let mut m = store(true);
    add_e8(&mut m, 1, Datastore::Candidate);
    m.acquire_lock(Datastore::Running, 2).unwrap();
    let error = m.validate_candidate_datastore(1).unwrap_err();
    assert_eq!(error.tag, TagError::InUse);
    assert_eq!(running(&m), config_initial());
    // The session holding the lock on running can commit.
    m.validate_candidate_datastore(2).unwrap();
    assert!(entries(&running(&m)).contains_key("e8"));
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn lock_commit_other_session() {
    // The lock on candidate held by session 1 prevents session 2 from committing.
    let mut m = store(true);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    let error = m.validate_candidate_datastore(2).unwrap_err();
    assert_eq!(error.tag, TagError::InUse);
    assert_eq!(error.error_type, ErrorType::Protocol);
    assert_eq!(running(&m), config_initial());
    m.validate_candidate_datastore(1).unwrap();
}

// ---------------------------------------------------------------------------
// Store: locks
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.5-MUST-1, RFC6241-7.5-MUST-4
#[test]
fn lock_denied() {
    let mut m = store(true);
    assert_eq!(m.lock_holder(Datastore::Running), None);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    assert_eq!(m.lock_holder(Datastore::Running), Some(1));
    let error = m.acquire_lock(Datastore::Running, 2).unwrap_err();
    assert_eq!(error.tag, TagError::LockDenied);
    assert_eq!(error.severity, Severity::Error);
    assert!(
        error
            .info
            .iter()
            .any(|n| n.name == "session-id" && n.text.as_deref() == Some("1")),
        "error-info doit porter le session-id du détenteur"
    );
    // The holding session also cannot re-take its own lock.
    let error = m.acquire_lock(Datastore::Running, 1).unwrap_err();
    assert_eq!(error.tag, TagError::LockDenied);
    assert!(
        error
            .info
            .iter()
            .any(|n| n.name == "session-id" && n.text.as_deref() == Some("1"))
    );
    // The two datastores have separate locks.
    m.acquire_lock(Datastore::Candidate, 2).unwrap();
    assert_eq!(m.lock_holder(Datastore::Candidate), Some(2));
    assert_eq!(m.lock_holder(Datastore::Running), Some(1));
}

// exigence: RFC6241-7.5-MUST-2
#[test]
fn lock_blocks_write() {
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    let prior = m.snapshot(Datastore::Running);
    let errors = m
        .edit(
            2,
            Datastore::Running,
            &interfaces_edit(CREATE_E8),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap_err();
    single_tag(&errors, TagError::InUse);
    assert_eq!(m.snapshot(Datastore::Running), prior);
    // Reading remains allowed for everyone.
    assert_eq!(running(&m), prior);
    // The holding session writes without obstacle.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit(CREATE_E8),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert!(entries(&running(&m)).contains_key("e8"));
    // The lock on running does not block candidate.
    add_e8(&mut m, 2, Datastore::Candidate);
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn unlock_by_other_session() {
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    let error = m.unlock(Datastore::Running, 2).unwrap_err();
    assert_eq!(error.tag, TagError::OperationFailed);
    assert_eq!(m.lock_holder(Datastore::Running), Some(1));
    // Unlocking without a lock: same error.
    let error = m.unlock(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(error.tag, TagError::OperationFailed);
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn unlock_released() {
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    m.unlock(Datastore::Running, 1).unwrap();
    assert_eq!(m.lock_holder(Datastore::Running), None);
    m.acquire_lock(Datastore::Running, 2).unwrap();
    assert_eq!(m.lock_holder(Datastore::Running), Some(2));
}

// exigence: BRIEF-BANC-2
#[test]
fn unlock_candidate_abandoned() {
    // Contract §13 (RFC 6241 §8.3.5.2): releasing the candidate lock abandons its changes.
    let mut m = store(true);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    add_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modified());
    m.unlock(Datastore::Candidate, 1).unwrap();
    assert!(!m.candidate_modified());
    assert_eq!(candidate(&m), running(&m));
}

// exigence: RFC6241-7.5-MUST-4
#[test]
fn lock_candidate_modified() {
    // RFC 6241 §7.5: no lock on candidate if it contains uncommitted changes.
    // The WP014 contract fixes the tag: operation-failed (lock-denied is reserved for a lock already held).
    let mut m = store(true);
    add_e8(&mut m, 2, Datastore::Candidate);
    let error = m.acquire_lock(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(error.tag, TagError::OperationFailed);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    // Once the changes are abandoned, the lock is granted.
    m.abandon_candidate(2);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    assert_eq!(m.lock_holder(Datastore::Candidate), Some(1));
}

// exigence: RFC6241-2.1-MUST-2
#[test]
fn session_end_released() {
    // RFC 6241 §2.1: a connection's resources are released when it is closed.
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    add_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modified());
    m.release_session(1);
    assert_eq!(m.lock_holder(Datastore::Running), None);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    // Candidate changes made under lock are abandoned.
    assert!(!m.candidate_modified());
    assert_eq!(candidate(&m), running(&m));
    // Locks are taken by the next session without error.
    m.acquire_lock(Datastore::Running, 2).unwrap();
    m.acquire_lock(Datastore::Candidate, 2).unwrap();
}

// exigence: BRIEF-BANC-2
#[test]
fn session_end_without_lock_keeps_candidate() {
    // A session that did not hold the candidate lock abandons nothing when it leaves;
    // it also does not release the locks of other sessions.
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 2).unwrap();
    add_e8(&mut m, 3, Datastore::Candidate);
    m.release_session(1);
    assert!(m.candidate_modified());
    assert!(entries(&candidate(&m)).contains_key("e8"));
    assert_eq!(m.lock_holder(Datastore::Running), Some(2));
}

// ---------------------------------------------------------------------------
// Store: snapshot and lines
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn snapshot_is_a_copy() {
    let mut m = store(true);
    let prior = m.snapshot(Datastore::Running);
    assert_eq!(prior, config_initial());
    add_e8(&mut m, 1, Datastore::Running);
    assert_eq!(
        prior,
        config_initial(),
        "l'instantané ne suit pas le magasin"
    );
    assert_ne!(m.snapshot(Datastore::Running), prior);
}

// exigence: BRIEF-BANC-2
#[test]
fn shared_store_initial_config() {
    // The initial configuration is shared via Arc and copied on first modification:
    // modifying one store must never change the other one nor the shared configuration.
    let shared_flag = Arc::new(config_initial());
    let mut a = SimulatedStore::new(schema(), Some(Arc::clone(&shared_flag)), true).unwrap();
    let b = SimulatedStore::new(schema(), Some(Arc::clone(&shared_flag)), true).unwrap();
    add_e8(&mut a, 1, Datastore::Running);
    assert!(entries(&running(&a)).contains_key("e8"));
    assert_eq!(running(&b), config_initial());
    assert_eq!(*shared_flag, config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn line_count() {
    let mut m = store(true);
    let count = |m: &SimulatedStore| {
        m.snapshot(Datastore::Running)
            .serialize_indented()
            .lines()
            .count()
    };
    assert_eq!(m.line_count(Datastore::Running), count(&m));
    // data (2) + interfaces (2) + 2 interfaces of 2 + 3 lines + system (2) + dns (1).
    assert_eq!(m.line_count(Datastore::Running), 17);
    add_e8(&mut m, 1, Datastore::Running);
    assert_eq!(m.line_count(Datastore::Running), count(&m));
    assert_eq!(m.line_count(Datastore::Running), 22);
    // candidate did not change.
    assert_eq!(m.line_count(Datastore::Candidate), 17);
}
