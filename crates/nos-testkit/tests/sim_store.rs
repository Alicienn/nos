//! Tests d'acceptation verrouillés (WP015T) : XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin du simulateur NETCONF (sans réseau).
//!
//! Écrits contre les signatures publiques du contrat `contrats/nos-testkit/testkit.md`
//! (la §13 prime). Convention de lecture : un test ne dit « erreur » que s'il en précise
//! le `error-tag` ; les données sont comparées par leurs valeurs, jamais par leur ordre
//! quand le contrat ne fixe pas l'ordre.

// Exigences non applicables à ce fichier (les autres sont déclarées dans sim_netconf.rs) :
// exigence-na: RFC6241-7.5-MUST-3 le simulateur n'a ni accès SNMP ni accès CLI
// exigence-na: RFC6241-7.9-MUST-1 pas de :confirmed-commit en J0 (capacité non annoncée)

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_testkit::sim_store::{
    XmlAttribute, LightPath, Datastore, ListDefinition, RpcError, SchemaError, XmlError,
    SubtreeFilter, SimulatedStore, NS_NETCONF_BASE, NodeXml, OperationDefault, OperationEdition,
    ErrorOption, LightSchema, Selector, Severity, CopySource, TagError, ErrorType,
};
use proptest::prelude::*;

/// Espace de noms des données d'essai.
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

    /// Configuration initiale : deux interfaces et un système avec un DNS.
    pub fn config_initial() -> NodeXml {
        data_xml(&format!("{INTERFACES_XML}{SYSTEM_XML}"))
    }

    /// `<config>` contenant `content` ; le préfixe `nc` désigne l'espace de noms de base.
    pub fn config_edit(content: &str) -> NodeXml {
        NodeXml::parse(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{content}</config>"
        ))
        .unwrap()
    }

    /// `<config>` avec des entrées de la liste `interface`.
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

    /// Schéma léger : la liste `interface` (clé `name`) et la liste de feuilles `dns`.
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

    /// Entrées de la liste `interface` : nom de l'entrée -> (nom de feuille -> texte).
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

    /// Entrées attendues : (nom, mtu, description).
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

    /// Les deux entrées de départ.
    pub fn initial() -> Entries {
        expected(&[
            ("e1", Some("1500"), Some("un")),
            ("e2", Some("9000"), Some("deux")),
        ])
    }

    /// Valeurs triées de la liste de feuilles `system/dns`.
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

    /// Élément d'essai dans l'espace de noms `NS_IF`.
    pub fn el(name: &str) -> NodeXml {
        NodeXml::element(Some(NS_IF), name)
    }

    /// Filtre de sous-arbre dont les enfants sont `children`.
    pub fn filter(children: Vec<NodeXml>) -> SubtreeFilter {
        let mut f = NodeXml::element(Some(NS_NETCONF_BASE), "filter")
            .with_attribute(None, "type", "subtree");
        for e in children {
            f = f.with_child(e);
        }
        SubtreeFilter::parse(&f).unwrap()
    }

    /// Descendants (à tout niveau) portant ce nom local.
    pub fn descendants<'a>(n: &'a NodeXml, name: &str, output: &mut Vec<&'a NodeXml>) {
        for e in &n.children {
            if e.name == name {
                output.push(e);
            }
            descendants(e, name, output);
        }
    }

    /// Ajoute `e8` (name, mtu, description) à `ds` au nom de `session`.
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

    /// Contrôle qu'une erreur unique a ce `error-tag`.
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
    // `child` rend le premier ; `named_children` rend tous les homonymes du même espace.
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
    // L'ordre des attributs n'est pas fixé par le contrat : on trie par nom.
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
    // RFC 6241 §3.2 : pas de déclaration de type de document dans le contenu NETCONF.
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
    // Un conteneur prend deux lignes (ouverture, fermeture), une feuille une seule :
    // a et b sont des conteneurs, c et d des feuilles, soit 2 + 2 + 1 + 1 = 6 lignes
    // (voir l'exemple a > b du contrat : 3 lignes).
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
    // Au moins un caractère non blanc ; espaces de bord possibles ; pas de caractère de contrôle.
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

/// Arbres de profondeur au plus 4, de 0 à 5 enfants par nœud, avec deux espaces de noms.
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
// Sélecteur et schéma léger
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

    // Sans prédicat : les deux interfaces, dans l'ordre du document.
    let all_of_them = Selector::parse("/interfaces/interface/name")
        .unwrap()
        .select(&data);
    let names: Vec<_> = all_of_them.iter().map(|n| n.text.clone().unwrap()).collect();
    assert_eq!(names, vec!["e1".to_string(), "e2".to_string()]);

    // Aucune correspondance.
    let none_one = Selector::parse("/interfaces/interface[name='e9']/mtu")
        .unwrap()
        .select(&data);
    assert!(none_one.is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn selector_does_not_name_root() {
    // La première étape désigne un enfant de la racine fournie (contrat §9 et §13).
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

    // Chemin mal formé : l'erreur porte le chemin tel qu'écrit.
    let bad = "lists:\n  - path: pas-un-chemin\n    keys: [name]\n";
    assert!(matches!(
        LightSchema::from_yaml(bad),
        Err(SchemaError::Path { ref path, .. }) if path == "pas-un-chemin"
    ));
    // YAML invalide.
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
// Erreurs RPC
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
    // Après un passage par le texte.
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
    // error-tag manquant.
    let without_tag = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "protocol"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&without_tag),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-tag"
    ));
    // error-tag inconnu.
    let unknown_tag = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "protocol"))
        .with_child(element("error-tag", "pas-un-tag"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&unknown_tag),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-tag"
    ));
    // error-type inconnu.
    let unknown_type = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
        .with_child(element("error-type", "autre"))
        .with_child(element("error-tag", "in-use"))
        .with_child(element("error-severity", "error"));
    assert!(matches!(
        RpcError::from_xml(&unknown_type),
        Err(XmlError::InvalidField { ref field, .. }) if field == "error-type"
    ));
    // error-severity manquant.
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
    // RFC 6241 §7.2, attribut operation
    assert_eq!(OperationEdition::Merge.as_text(), "merge");
    assert_eq!(OperationEdition::Replace.as_text(), "replace");
    assert_eq!(OperationEdition::Create.as_text(), "create");
    assert_eq!(OperationEdition::Delete.as_text(), "delete");
    assert_eq!(OperationEdition::Remove.as_text(), "remove");
}

// ---------------------------------------------------------------------------
// Filtre de sous-arbre (RFC 6241 §6)
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn filter_absent() {
    // RFC 6241 §7.1 et §6.4.1 : sans filtre, toute la configuration.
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
    // RFC 6241 §6.4.2 : un filtre vide ne retient rien.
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
    // Un élément d'un espace de noms absent de la configuration ne retient rien.
    let other = NodeXml::element(Some("urn:autre"), "interfaces");
    let outcome = filter(vec![other]).apply(&config_initial());
    assert_eq!(outcome.name, "data");
    assert!(outcome.children.is_empty());
}

// exigence: RFC6241-6.2.1-MUST-2
#[test]
fn filter_item_without_namespace() {
    // Un élément du filtre sans espace de noms est évalué dans tous les espaces de noms
    // que le serveur connaît.
    let without_ns = NodeXml::element(None, "interfaces");
    let outcome = filter(vec![without_ns]).apply(&config_initial());
    assert_eq!(entries(&outcome), initial());
    assert!(dns(&outcome).is_empty());
}

// exigence: BRIEF-BANC-2
#[test]
fn filter_container() {
    // RFC 6241 §6.2.3 : un nœud conteneur seul retient tout son sous-arbre.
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
    // RFC 6241 §6.2.4 : un nœud de sélection ne retient que ses homonymes.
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
    // RFC 6241 §6.4.5 : une correspondance de contenu retient l'entrée entière, pas les autres.
    let f =
        filter(vec![el("interfaces").with_child(
            el("interface").with_child(el("name").with_text("e1")),
        )]);
    let outcome = f.apply(&config_initial());
    assert_eq!(
        entries(&outcome),
        expected(&[("e1", Some("1500"), Some("un"))])
    );
    // Aucune correspondance : pas d'entrée.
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
    // RFC 6241 §6.4.6 : avec un nœud de contenu et un nœud de sélection, l'entrée retenue
    // montre la clé et les feuilles demandées, pas les autres.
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
    // RFC 6241 §6.2.2 et §6.4.8 : seuls les éléments dont l'attribut a la valeur demandée.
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
    // RFC 6241 §6.4.7 : plusieurs sous-arbres demandés, tous rendus.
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
// Magasin : création
// ---------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[test]
fn store_invalid_root() {
    // Contrat §13 : la racine de la configuration initiale doit être <data>.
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
    // Contrat : un datastore absent répond partout operation-not-supported.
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
    // Sans erreur possible : <data/> vide, 0 ligne, pas de détenteur, pas de modification.
    let empty = m.snapshot(Datastore::Candidate);
    assert_eq!(empty.name, "data");
    assert!(empty.children.is_empty());
    assert_eq!(m.line_count(Datastore::Candidate), 0);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    assert!(!m.candidate_modified());
    m.abandon_candidate(1);
    // Running est intact.
    assert_eq!(running(&m), config_initial());
}

// ---------------------------------------------------------------------------
// Magasin : edit-config
// ---------------------------------------------------------------------------

// exigence: RFC6241-7.2-MUST-1, RFC6241-7.2-MUST-2
#[test]
fn edit_merge_created_and_merged() {
    // RFC 6241 §7.2, attribut operation : merge crée ce qui manque et fusionne le reste.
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

    // Une feuille d'une entrée existante : remplacée ; les autres feuilles restent.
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
    // Le reste de la configuration n'a pas bougé ; candidate non plus.
    assert_eq!(dns(&running(&m)), vec!["1.1.1.1".to_string()]);
    assert_eq!(candidate(&m), config_initial());
}

// exigence: BRIEF-BANC-2
#[test]
fn edit_replace() {
    // RFC 6241 §7.2, attribut operation : replace ne garde que le contenu fourni.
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
    // replace d'une entrée absente : elle est créée.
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
    // RFC 6241 §7.2, attribut operation : create sur une donnée existante.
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
    // create d'une entrée absente : créée.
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
    // RFC 6241 §7.2, attribut operation : delete d'une donnée absente.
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
    // RFC 6241 §7.2, attribut operation : delete et remove retirent une donnée présente.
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

    // Suppression d'une feuille seulement.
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
    // RFC 6241 §7.2, attribut operation : remove d'une donnée absente réussit sans rien changer.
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
    // RFC 6241 §7.2, default-operation none (contrat §16.6) : sur un emplacement existant,
    // un élément sans attribut operation ne modifie rien.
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
    // Sur un emplacement absent : data-missing (type application), datastore inchangé.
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
    // Une entrée portant un attribut operation est, elle, appliquée.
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
    // RFC 6241 §7.2, default-operation replace : tout le datastore est remplacé.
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
    // RFC 6241 §7.2, error-option stop-on-error : la première erreur arrête tout.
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
    // Contrat : stop-on-error garde les modifications déjà faites avant l'erreur.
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
    // RFC 6241 §7.2, error-option continue-on-error : le reste est appliqué, toutes les
    // erreurs sont rendues.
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

    // Deux erreurs, un succès.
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
    // La capacité :rollback-on-error n'est pas annoncée en J0, mais le magasin sait déjà
    // l'appliquer : dès qu'une erreur survient, rien n'est modifié (même les changements
    // réussis qui précèdent).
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
    // Contrat : une racine qui n'est pas <config> donne bad-element.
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
    // Une liste de feuilles : les entrées sont identifiées par leur texte, sans doublon.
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
    // Le même merge une seconde fois ne change rien.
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
    // RFC 6241 §7.3 : la cible prend le contenu fourni.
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
    // RFC 6241 §7.3 : toute la configuration est remplacée, pas fusionnée.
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
    // RFC 6241 §7.3 : copie de running vers candidate.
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
    // La session qui tient le verrou peut écrire.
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
    // RFC 6241 §7.4 : on ne supprime pas running.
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
// Magasin : candidate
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
    // RFC 6241 §8.3.4.2 : discard-changes remet candidate à l'état de running.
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
    // La session qui tient le verrou de running peut valider.
    m.validate_candidate_datastore(2).unwrap();
    assert!(entries(&running(&m)).contains_key("e8"));
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[test]
fn lock_commit_other_session() {
    // Le verrou de candidate tenu par la session 1 empêche la session 2 de valider.
    let mut m = store(true);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    let error = m.validate_candidate_datastore(2).unwrap_err();
    assert_eq!(error.tag, TagError::InUse);
    assert_eq!(error.error_type, ErrorType::Protocol);
    assert_eq!(running(&m), config_initial());
    m.validate_candidate_datastore(1).unwrap();
}

// ---------------------------------------------------------------------------
// Magasin : verrous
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
    // La session détentrice ne peut pas non plus reprendre son propre verrou.
    let error = m.acquire_lock(Datastore::Running, 1).unwrap_err();
    assert_eq!(error.tag, TagError::LockDenied);
    assert!(
        error
            .info
            .iter()
            .any(|n| n.name == "session-id" && n.text.as_deref() == Some("1"))
    );
    // Les deux datastores ont des verrous distincts.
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
    // La lecture reste permise à tous.
    assert_eq!(running(&m), prior);
    // La session détentrice écrit sans obstacle.
    m.edit(
        1,
        Datastore::Running,
        &interfaces_edit(CREATE_E8),
        OperationDefault::Merge,
        ErrorOption::StopOnError,
    )
    .unwrap();
    assert!(entries(&running(&m)).contains_key("e8"));
    // Le verrou de running ne bloque pas candidate.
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
    // Déverrouiller sans verrou : même erreur.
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
    // Contrat §13 (RFC 6241 §8.3.5.2) : rendre le verrou de candidate abandonne ses changements.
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
    // RFC 6241 §7.5 : pas de verrou sur candidate si elle contient des changements non validés.
    // Le contrat WP014 fixe le tag : operation-failed (lock-denied est réservé au verrou déjà tenu).
    let mut m = store(true);
    add_e8(&mut m, 2, Datastore::Candidate);
    let error = m.acquire_lock(Datastore::Candidate, 1).unwrap_err();
    assert_eq!(error.tag, TagError::OperationFailed);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    // Une fois les changements abandonnés, le verrou est accordé.
    m.abandon_candidate(2);
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    assert_eq!(m.lock_holder(Datastore::Candidate), Some(1));
}

// exigence: RFC6241-2.1-MUST-2
#[test]
fn session_end_released() {
    // RFC 6241 §2.1 : les ressources d'une connexion sont libérées à sa fermeture.
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 1).unwrap();
    m.acquire_lock(Datastore::Candidate, 1).unwrap();
    add_e8(&mut m, 1, Datastore::Candidate);
    assert!(m.candidate_modified());
    m.release_session(1);
    assert_eq!(m.lock_holder(Datastore::Running), None);
    assert_eq!(m.lock_holder(Datastore::Candidate), None);
    // Les changements de candidate faits sous verrou sont abandonnés.
    assert!(!m.candidate_modified());
    assert_eq!(candidate(&m), running(&m));
    // Les verrous sont pris par la session suivante sans erreur.
    m.acquire_lock(Datastore::Running, 2).unwrap();
    m.acquire_lock(Datastore::Candidate, 2).unwrap();
}

// exigence: BRIEF-BANC-2
#[test]
fn session_end_without_lock_keeps_candidate() {
    // Une session qui ne tenait pas le verrou de candidate n'abandonne rien en partant ;
    // elle ne libère pas non plus les verrous des autres.
    let mut m = store(true);
    m.acquire_lock(Datastore::Running, 2).unwrap();
    add_e8(&mut m, 3, Datastore::Candidate);
    m.release_session(1);
    assert!(m.candidate_modified());
    assert!(entries(&candidate(&m)).contains_key("e8"));
    assert_eq!(m.lock_holder(Datastore::Running), Some(2));
}

// ---------------------------------------------------------------------------
// Magasin : instantané et lignes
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
    // La configuration initiale est partagée par Arc et copiée à la première modification :
    // modifier un magasin ne doit jamais changer l'autre ni la configuration partagée.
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
    // data (2) + interfaces (2) + 2 interfaces de 2 + 3 lignes + systeme (2) + dns (1).
    assert_eq!(m.line_count(Datastore::Running), 17);
    add_e8(&mut m, 1, Datastore::Running);
    assert_eq!(m.line_count(Datastore::Running), count(&m));
    assert_eq!(m.line_count(Datastore::Running), 22);
    // candidate n'a pas changé.
    assert_eq!(m.line_count(Datastore::Candidate), 17);
}
