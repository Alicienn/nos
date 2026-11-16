//! Properties (WP212T, `proptest`): branch fingerprints and `branches_different` of `nos-store`.
//!
//! A small in-memory model (`Content`: interfaces, labels, rules) is used to build
//! trees of the test module `example-st` in varied insertion orders. Each property runs
//! on 256 cases; the 256-bit fingerprint gives no collision in tests.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::fingerprints::{BranchFingerprint, branches_different, fingerprint_tree};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const EXAMPLE_ST: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(EXAMPLE_ST, FormatSource::Yang),
            "module de test",
        );
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn root(a: &DataTree) -> Option<BranchFingerprint> {
    fingerprint_tree(a, &DataPath::root())
}

/// Content of a test config.
#[derive(Debug, Clone, PartialEq)]
struct Content {
    /// Interface -> (description, mtu).
    interfaces: BTreeMap<String, (Option<String>, Option<u16>)>,
    tags: BTreeSet<String>,
    /// Rules, in the user's order (list `ordered-by user`).
    rules: Vec<String>,
}

fn content() -> impl Strategy<Value = Content> {
    (
        prop::collection::btree_map(
            "[a-d]",
            (prop::option::of("[a-c]{1,2}"), prop::option::of(0u16..4)),
            0..4,
        ),
        prop::collection::btree_set("[a-c]", 0..3),
        prop::collection::vec("[a-c]", 0..4),
    )
        .prop_map(|(interfaces, tags, rules)| {
            let mut views = BTreeSet::new();
            let rules = rules
                .into_iter()
                .filter(|r| views.insert(r.clone()))
                .collect();
            Content {
                interfaces,
                tags,
                rules,
            }
        })
}

/// A modification of a content.
#[derive(Debug, Clone)]
struct Mutation {
    kind: u8,
    name: String,
    value: String,
}

fn mutation() -> impl Strategy<Value = Mutation> {
    (0u8..6, "[a-d]", "[a-c]{1,2}").prop_map(|(kind, name, value)| Mutation { kind, name, value })
}

fn mutate(c: &Content, m: &Mutation) -> Content {
    let mut r = c.clone();
    match m.kind {
        0 => r.interfaces.entry(m.name.clone()).or_default().0 = Some(m.value.clone()),
        1 => r.interfaces.entry(m.name.clone()).or_default().1 = Some(m.value.len() as u16 + 10),
        2 => {
            r.interfaces.remove(&m.name);
        }
        3 => {
            r.tags.insert(m.value.clone());
        }
        4 => {
            r.tags.remove(&m.value);
        }
        _ => r.rules.reverse(),
    }
    r
}

fn mix(seed: u64, text: &str) -> u64 {
    let mut h = seed ^ 0x9e37_79b9_7f4a_7c15;
    for b in text.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        h ^= h >> 29;
    }
    h
}

/// Builds the tree of a content; `seed` changes the insertion order (interfaces, leaves,
/// labels, placement of rules), never the content.
fn build(c: &Content, seed: u64) -> DataTree {
    let mut a = DataTree::new(ctx());
    let rules = |a: &mut DataTree| {
        for r in &c.rules {
            succeeded(
                a.create(&cur_path(&format!("/ex-st:conf/regle[id='{r}']"))),
                "règle",
            );
        }
    };
    if seed & 2 == 0 {
        rules(&mut a);
    }
    let mut names: Vec<&String> = c.interfaces.keys().collect();
    names.sort_by_key(|name| mix(seed, name));
    for name in names {
        let (description, mtu) = &c.interfaces[name];
        let base = format!("/ex-st:conf/interface[name='{name}']");
        succeeded(a.create(&cur_path(&base)), "interface");
        let mut leaves: Vec<(String, String)> = Vec::new();
        if let Some(d) = description {
            leaves.push((format!("{base}/description"), d.clone()));
        }
        if let Some(m) = mtu {
            leaves.push((format!("{base}/mtu"), m.to_string()));
        }
        if seed & 1 == 1 {
            leaves.reverse();
        }
        for (path, value) in leaves {
            succeeded(a.define_text(&cur_path(&path), &value), &path);
        }
    }
    let mut tags: Vec<&String> = c.tags.iter().collect();
    tags.sort_by_key(|t| mix(seed, t));
    for t in tags {
        succeeded(
            a.define_text(&cur_path(&format!("/ex-st:conf/tag[.='{t}']")), t),
            "tag",
        );
    }
    if seed & 2 == 2 {
        rules(&mut a);
    }
    a
}

/// Paths of all nodes of the tree (the root included).
fn paths(a: &DataTree) -> Vec<DataPath> {
    let mut v = vec![DataPath::root()];
    v.extend(a.browse().map(|(c, _)| c));
    v
}

/// Second content of a pair: independent, identical, or slightly modified.
fn pair() -> impl Strategy<Value = (Content, Content)> {
    (content(), content(), 0u8..3, mutation()).prop_map(|(a, other, mode, m)| {
        let b = match mode {
            0 => other,
            1 => a.clone(),
            _ => mutate(&a, &m),
        };
        (a, b)
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_meme_contenu_meme_empreinte(c in content(), g1 in any::<u64>(), g2 in any::<u64>()) {
        let a = build(&c, g1);
        let b = build(&c, g2);
        prop_assert_eq!(paths(&a), paths(&b));
        for path in paths(&a) {
            let ea = fingerprint_tree(&a, &path);
            prop_assert!(ea.is_some(), "pas d'empreinte à {}", path);
            prop_assert_eq!(ea, fingerprint_tree(&b, &path), "à {}", path);
        }
        prop_assert_eq!(root(&a), root(&b));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_contenu_different_empreinte_differente(
        (ca, cb) in pair(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = build(&ca, g1);
        let b = build(&cb, g2);
        let d = succeeded(diff(&a, &b), "différence");
        // Equal if and only if the diff is empty.
        prop_assert_eq!(root(&a) == root(&b), d.is_empty());
        prop_assert!(root(&a).is_some() && root(&b).is_some());
        // And an equal content gives the same fingerprints everywhere.
        if d.is_empty() {
            for path in paths(&a) {
                prop_assert_eq!(fingerprint_tree(&a, &path), fingerprint_tree(&b, &path));
            }
        }
        prop_assert_eq!(ca == cb, d.is_empty());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_branches_differentes_egal_diff(
        (ca, cb) in pair(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = build(&ca, g1);
        let b = build(&cb, g2);
        let expected = succeeded(diff(&a, &b), "différence").touched_paths();
        let lu = succeeded(
            branches_different(&a, &b, &DataPath::root()),
            "branches_different",
        );
        prop_assert!(lu.windows(2).all(|w| w[0] < w[1]), "pas trié : {:?}", lu);
        prop_assert_eq!(lu, expected);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_racine_change_ssi_diff_non_vide(
        c in content(),
        m in mutation(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = build(&c, g1);
        let modified = mutate(&c, &m);
        let b = build(&modified, g2);
        let d = succeeded(diff(&a, &b), "différence");
        prop_assert_eq!(root(&a) != root(&b), !d.is_empty());
        // A modification that does not change the content leaves the root as is.
        prop_assert_eq!(c == modified, root(&a) == root(&b));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_changement_local_ne_change_pas_les_freres(
        mut c in content(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
        new_value in "[x-z]{1,2}",
    ) {
        // An interface "k" with a description; we change this description.
        c.interfaces.insert("k".to_owned(), (Some("d".to_owned()), Some(7)));
        let mut c2 = c.clone();
        c2.interfaces.insert("k".to_owned(), (Some(new_value), Some(7)));
        let a = build(&c, g1);
        let b = build(&c2, g2);
        let modified = cur_path("/ex-st:conf/interface[name='k']/description");
        for path in paths(&a) {
            let ea = fingerprint_tree(&a, &path);
            let eb = fingerprint_tree(&b, &path);
            prop_assert!(ea.is_some() && eb.is_some(), "absente à {}", path);
            if path.is_prefix_of(&modified) {
                // The modified node, its ancestors and the root change.
                prop_assert_ne!(ea, eb, "{} aurait dû changer", path);
            } else if modified.is_prefix_of(&path) {
                // Descendants of the modified node: a leaf has none.
                prop_assert!(false, "descendant inattendu {}", path);
            } else {
                // Any other branch: unchanged.
                prop_assert_eq!(ea, eb, "{} n'aurait pas dû changer", path);
            }
        }
    }
}
