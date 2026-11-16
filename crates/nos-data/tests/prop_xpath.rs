//! Propriétés (WP210T, `proptest`) de l'évaluation XPath de `nos_data::xpath`.
//!
//! Les modules YANG sont ceux de `xpath.rs` (recopiés : un fichier de test ne partage rien avec un
//! autre). Les arbres ont de 0 à 6 entrées d'interface (jusqu'à une quarantaine de nœuds) et de 0 à
//! 3 entrées de `example-yp`. Un cas qui échoue se recopie en test d'exemple dans `xpath.rs`
//! (`failure_persistence: None`).

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::errors::XPathError;
use nos_data::xpath::{XPathContext, Expression, XPathLimits, Prefixes, XPathValue};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const EXAMPLE_XP: &str = r#"
module ex-xp {
  yang-version 1.1; namespace "urn:example:xp"; prefix xp;
  identity lien;
  identity ethernet { base lien; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf desc { type string; }
      leaf-list tag { type string; }
    }
  }
  container vide { leaf v { type string; } }
}
"#;

const EXAMPLE_YP: &str = r#"
module ex-yp {
  yang-version 1.1; namespace "urn:example:yp"; prefix yp;
  container interfaces {
    leaf z { type string; }
    list interface { key name; leaf name { type string; } }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn schema() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let mut b = ContextBuilder::new();
        for m in [EXAMPLE_XP, EXAMPLE_YP] {
            b = succeeded(
                b.add_module_text(m, FormatSource::Yang),
                "module de test",
            );
        }
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

fn prefixes() -> Prefixes {
    Prefixes::new()
        .with("xp", "ex-xp")
        .with("yp", "ex-yp")
        .with_current_module("ex-xp")
}

fn norm(a: &DataTree, text: &str) -> DataPath {
    let raw = succeeded(DataPath::parse(text), text);
    succeeded(raw.resolve(a.schema()), text).0
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&norm(a, path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&norm(a, path)), path);
}

/// Une entrée d'interface engendrée.
#[derive(Debug, Clone)]
struct Entry {
    name: u8,
    mtu: Option<u16>,
    enabled: Option<bool>,
    desc: Option<String>,
    tags: Vec<u8>,
}

/// Plan d'un arbre : entrées d'interface et entrées de `example-yp`.
#[derive(Debug, Clone)]
struct Plan {
    entries: Vec<Entry>,
    others: Vec<u8>,
    z: Option<String>,
}

fn entry() -> impl Strategy<Value = Entry> {
    (
        0u8..8,
        proptest::option::of(0u16..3000),
        proptest::option::of(any::<bool>()),
        proptest::option::of("[a-z ]{0,6}"),
        proptest::collection::vec(0u8..5, 0..3),
    )
        .prop_map(|(name, mtu, enabled, desc, tags)| Entry {
            name,
            mtu,
            enabled,
            desc,
            tags,
        })
}

fn plan() -> impl Strategy<Value = Plan> {
    (
        proptest::collection::vec(entry(), 0..7),
        proptest::collection::vec(0u8..5, 0..4),
        proptest::option::of("[a-z]{0,4}"),
    )
        .prop_map(|(entries, others, z)| Plan { entries, others, z })
}

fn build(p: &Plan) -> DataTree {
    let mut a = DataTree::new(schema());
    for en in &p.entries {
        let base = format!("/ex-xp:interfaces/interface[name='if{}']", en.name);
        created(&mut a, &base);
        if let Some(m) = en.mtu {
            txt(&mut a, &format!("{base}/mtu"), &m.to_string());
        }
        if let Some(b) = en.enabled {
            txt(&mut a, &format!("{base}/enabled"), &b.to_string());
        }
        if let Some(d) = &en.desc {
            txt(&mut a, &format!("{base}/desc"), d);
        }
        for t in &en.tags {
            txt(&mut a, &format!("{base}/tag[.='t{t}']"), &format!("t{t}"));
        }
    }
    for n in &p.others {
        created(&mut a, &format!("/ex-yp:interfaces/interface[name='y{n}']"));
    }
    if let Some(z) = &p.z {
        txt(&mut a, "/ex-yp:interfaces/z", z);
    }
    a
}

fn root(a: &DataTree) -> XPathContext<'_> {
    XPathContext::new(a, &DataPath::root())
}

/// Préfixe XPath d'un nom de module de test.
fn prefix_of(module: &str) -> &'static str {
    if module == "ex-yp" { "yp" } else { "xp" }
}

/// Écrit un chemin normalisé comme une expression XPath absolue.
fn path_to_xpath(c: &DataPath) -> String {
    let mut s = String::new();
    for Step {
        module,
        name,
        predicate,
    } in c.steps()
    {
        s.push('/');
        let path_prefix = prefix_of(module.as_deref().unwrap_or("ex-xp"));
        s.push_str(&format!("{path_prefix}:{name}"));
        match predicate {
            Predicate::NoneValue => {}
            Predicate::Keys(keys) => {
                for (k, v) in keys {
                    s.push_str(&format!("[{path_prefix}:{k}='{v}']"));
                }
            }
            Predicate::DataValue(v) => s.push_str(&format!("[.='{v}']")),
        }
    }
    s
}

/// Expressions de la batterie : toutes rendent des ensembles de nœuds.
const SETS: [&str; 16] = [
    "//*",
    "//xp:interface",
    "//xp:interface/xp:name",
    "//xp:mtu | //xp:enabled",
    "//xp:name | //xp:mtu | //xp:tag",
    "/xp:interfaces/xp:interface[xp:mtu > 1000]",
    "//xp:interface[position() > 1]",
    "//xp:name/ancestor::*",
    "//xp:mtu/following::*",
    "//xp:mtu/preceding::*",
    "//xp:interface/following-sibling::*",
    "//xp:interface/preceding-sibling::xp:interface",
    "//xp:tag/..",
    "//xp:interface/descendant-or-self::*",
    "/xp:interfaces/xp:interface/xp:tag[. = 't1']",
    "//xp:name[. = //xp:desc]",
];

fn set() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(SETS.to_vec())
}

fn rendered(a: &DataTree, text: &str) -> String {
    let c = root(a);
    let r = Expression::parse(text, &prefixes()).and_then(|x| x.evaluate(&c));
    format!("{r:?}")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: RFC7950-6.4-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_chemin_absolu_retrouve_le_noeud(p in plan()) {
        let a = build(&p);
        let c = root(&a);
        for (path, _) in a.browse() {
            let text = path_to_xpath(&path);
            let x = succeeded(Expression::parse(&text, &prefixes()), &text);
            let n = succeeded(x.evaluate_nodes(&c), &text);
            prop_assert_eq!(n, vec![path.clone()], "chemin {}", text);
        }
    }

    // exigence: RFC7950-6.4-SHOULD-1, BRIEF-TEST-2
    #[test]
    fn prop_evaluation_deterministe(p in plan(), t in set(), v in 0u16..3000) {
        let a = build(&p);
        let c = root(&a).with_variable("v", XPathValue::Count(f64::from(v)));
        let expressions = [
            t.to_owned(),
            format!("count({t})"),
            format!("string({t})"),
            format!("sum({t}) > $v"),
            format!("boolean({t})"),
        ];
        for text in &expressions {
            let x1 = Expression::parse(text, &prefixes());
            let x2 = Expression::parse(text, &prefixes());
            prop_assert_eq!(&x1, &x2, "deux compilations de {}", text);
            if let (Ok(x), Ok(y)) = (x1, x2) {
                let r1 = format!("{:?}", x.evaluate(&c));
                let r2 = format!("{:?}", x.evaluate(&c));
                let r3 = format!("{:?}", y.evaluate(&c));
                prop_assert_eq!(&r1, &r2, "deux évaluations de {}", text);
                prop_assert_eq!(&r1, &r3, "deux compilations de {}", text);
            }
        }
    }

    // exigence: RFC7950-6.4-SHOULD-1, BRIEF-TEST-2
    #[test]
    fn prop_ensemble_ordre_du_document_sans_doublon(p in plan(), t in set()) {
        let a = build(&p);
        let c = root(&a);
        let x = succeeded(Expression::parse(t, &prefixes()), t);
        let n = succeeded(x.evaluate_nodes(&c), t);
        // Position de chaque nœud de l'arbre dans l'ordre de `browse`.
        let position: std::collections::HashMap<DataPath, usize> = a
            .browse()
            .enumerate()
            .map(|(i, (path, _))| (path, i))
            .collect();
        let mut seen_items = HashSet::new();
        for path in &n {
            prop_assert!(seen_items.insert(path.clone()), "doublon {} dans {}", path, t);
        }
        // Les nœuds qui ne sont pas dans l'arbre (racine, conteneurs sans `presence` vides) n'ont
        // pas de position : les autres sont strictement croissants.
        let positions: Vec<usize> = n.iter().filter_map(|path| position.get(path).copied()).collect();
        for w in positions.windows(2) {
            prop_assert!(w[0] < w[1], "ordre du document violé dans {} : {:?}", t, n);
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-TEST-2
    #[test]
    fn prop_aucune_panique_expression_quelconque(p in plan(), text in expression_xpath()) {
        let a = build(&p);
        let limits = XPathLimits { steps: 200_000, ..XPathLimits::default() };
        let c = root(&a).with_variable("v", XPathValue::Count(3.0)).with_limits(limits);
        match Expression::parse(&text, &prefixes()) {
            Ok(x) => {
                let r = x.evaluate(&c);
                prop_assert!(
                    matches!(
                        r,
                        Ok(_)
                            | Err(
                                XPathError::UnknownFunction { .. }
                                    | XPathError::AbsentVariable { .. }
                                    | XPathError::Type { .. }
                                    | XPathError::LimitExceeded { .. }
                            )
                    ),
                    "erreur d'évaluation inattendue pour {} : {:?}", text, r
                );
            }
            Err(e) => {
                prop_assert!(
                    matches!(
                        e,
                        XPathError::Syntax { .. }
                            | XPathError::UnknownPrefix { .. }
                            | XPathError::LimitExceeded { .. }
                    ),
                    "erreur d'analyse inattendue pour {} : {:?}", text, e
                );
            }
        }
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_union_commutative_en_ensemble(p in plan(), x in set(), y in set()) {
        let a = build(&p);
        let ab = rendered(&a, &format!("({x}) | ({y})"));
        let ba = rendered(&a, &format!("({y}) | ({x})"));
        prop_assert_eq!(ab, ba, "{} | {}", x, y);
        // Une union avec soi-même ne change rien.
        let xx = rendered(&a, &format!("({x}) | ({x})"));
        prop_assert_eq!(xx, rendered(&a, x), "{}", x);
    }

    // exigence: NSO-TEMPLATE-FONCTION-01, BRIEF-TEST-2
    #[test]
    fn prop_string_nombre_coherents(integer in -1_000_000i64..1_000_000, huitiemes in -80_000i64..80_000, s in "[a-z ]{0,6}") {
        let a = DataTree::new(schema());
        let n = (integer as f64) + (huitiemes as f64) / 8.0;
        let c = root(&a)
            .with_variable("n", XPathValue::Count(n))
            .with_variable("s", XPathValue::Chain(s.clone()));
        let x = succeeded(Expression::parse("number(string($n))", &prefixes()), "number(string)");
        let r = succeeded(x.evaluate(&c), "number(string)");
        prop_assert_eq!(r, XPathValue::Count(n));
        // `boolean(string(x))` est vrai si et seulement si `x` est non vide.
        let b = succeeded(Expression::parse("boolean(string($s))", &prefixes()), "boolean(string)");
        prop_assert_eq!(succeeded(b.evaluate(&c), "boolean(string)"), XPathValue::Boolean(!s.is_empty()));
        prop_assert_eq!(XPathValue::Chain(s.clone()).as_boolean(), !s.is_empty());
        // Les formes de chaîne propres de `NaN` et des infinis.
        let nan = succeeded(Expression::parse("string(0 div 0)", &prefixes()), "nan");
        prop_assert_eq!(succeeded(nan.evaluate(&c), "nan"), XPathValue::Chain("NaN".to_owned()));
        let inf = succeeded(Expression::parse("string($n div 0)", &prefixes()), "inf");
        let expected = if n > 0.0 { "Infinity" } else if n < 0.0 { "-Infinity" } else { "NaN" };
        prop_assert_eq!(succeeded(inf.evaluate(&c), "inf"), XPathValue::Chain(expected.to_owned()));
    }
}

/// Grammaire XPath bornée : chemins, prédicats, opérateurs, fonctions connues et inconnues,
/// variables (définie `$v` et absente `$w`), littéraux.
fn expression_xpath() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        Just("1".to_owned()),
        Just("0 div 0".to_owned()),
        Just("'a'".to_owned()),
        Just("''".to_owned()),
        Just("$v".to_owned()),
        Just("$w".to_owned()),
        Just("true()".to_owned()),
        Just("/".to_owned()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("//*".to_owned()),
        Just("//xp:interface".to_owned()),
        Just("/xp:interfaces/xp:interface[1]/xp:mtu".to_owned()),
        Just("/yp:interfaces/yp:interface".to_owned()),
        Just("xp:interface/xp:tag".to_owned()),
        Just("ancestor::*".to_owned()),
        Just("following::xp:name".to_owned()),
        Just("@x".to_owned()),
        Just("/zz:a".to_owned()),
        Just("[".to_owned()),
    ];
    leaf.prop_recursive(4, 24, 3, |internal| {
        prop_oneof![
            (
                internal.clone(),
                proptest::sample::select(vec![
                    "+", "-", "*", "div", "mod", "=", "!=", "<", "<=", ">", ">=", "and", "or", "|"
                ]),
                internal.clone()
            )
                .prop_map(|(a, o, b)| format!("({a}) {o} ({b})")),
            (
                proptest::sample::select(vec![
                    "count",
                    "string",
                    "number",
                    "boolean",
                    "not",
                    "sum",
                    "name",
                    "local-name",
                    "string-length",
                    "normalize-space",
                    "floor",
                    "deref",
                    "enum-value",
                    "inconnue",
                    "current",
                    "last",
                    "position",
                    "true"
                ]),
                internal.clone()
            )
                .prop_map(|(f, a)| format!("{f}({a})")),
            (
                proptest::sample::select(vec![
                    "concat",
                    "contains",
                    "starts-with",
                    "substring-before",
                    "substring-after",
                    "re-match",
                    "derived-from",
                    "bit-is-set",
                    "translate",
                    "substring"
                ]),
                internal.clone(),
                internal.clone()
            )
                .prop_map(|(f, a, b)| format!("{f}({a}, {b})")),
            (internal.clone(), internal.clone()).prop_map(|(a, b)| format!("({a})[{b}]")),
            internal.clone().prop_map(|a| format!("-({a})")),
            internal.prop_map(|a| format!("//*[{a}]")),
        ]
    })
}
