//! Property tests (WP112T): tree, paths and values of `nos_data` (V15, V16, P09, P10,
//! A27, A28, A29). The YANG module is invented for these tests.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::NodeKind;
use proptest::prelude::*;

const T_DATA: &str = r#"
module t-donnees {
  yang-version 1.1; namespace "urn:nos:test:donnees"; prefix td;
  identity type-if; identity ethernet { base type-if; } identity boucle { base type-if; }
  typedef etat { type enumeration { enum active; enum inactive; } default active; }
  container racine {
    leaf nom-hote { type string { length "1..32"; } }
    leaf actif { type boolean; default true; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf description { type string { length "0..80"; } }
      leaf mtu { type uint16 { range "68..9216"; } default 1500; }
      leaf etat { type etat; }
      leaf genre { type identityref { base type-if; } }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      leaf poids { type decimal64 { fraction-digits 2; } }
      leaf drapeaux { type bits { bit a { position 0; } bit b { position 1; } bit c { position 5; } } }
      leaf boucle-locale { type empty; }
      leaf cle-publique { type binary; }
      leaf-list groupes { type string; ordered-by user; }
      leaf-list etiquettes { type string; }
      container surveillance { presence "surveillance active";
        leaf seuil { type uint8; mandatory true; } leaf periode { type uint16; default 30; } }
      container compteurs { config false; leaf entrees { type uint64; } }
      choice mode { default acces;
        case acces { leaf vlan { type uint16; default 1; } }
        case tronc { leaf-list vlans { type uint16; } } }
    }
    list voisin { key "adresse vrf"; leaf vrf { type string; } leaf adresse { type string; } leaf poids { type uint8; } }
    list regle { key seq; ordered-by user;
      leaf seq { type uint32; }
      leaf action { type enumeration { enum accepter; enum refuser; } mandatory true; }
      leaf commentaire { type string; } }
    list port { key id; leaf id { type uint32; }
      leaf principal { type leafref { path "../../interface/nom"; } }
      leaf cible { type instance-identifier; } }
    leaf-list serveurs { type string; ordered-by user; default "ntp1"; default "ntp2"; }
    leaf-list ports-libres { type uint16; }
  }
}
"#;

const T_AUG: &str = r#"
module t-aug {
  yang-version 1.1; namespace "urn:nos:test:aug"; prefix ta;
  import t-donnees { prefix td; }
  identity rapide { base td:type-if; }
  augment "/td:racine/td:interface" { leaf cout { type uint32; } }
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
            ContextBuilder::new().add_module_text(T_DATA, FormatSource::Yang),
            "module t-donnees",
        );
        let b = succeeded(b.add_module_text(T_AUG, FormatSource::Yang), "module t-aug");
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

// ---------------------------------------------------------------- paths

fn root() -> DataPath {
    DataPath::root().join(Step::simple(Some("t-donnees"), "racine"))
}

fn child(parent: &DataPath, name: &str) -> DataPath {
    parent.join(Step::simple(Some("t-donnees"), name))
}

fn entry(parent: &DataPath, name: &str, p: Predicate) -> DataPath {
    parent.join(Step::new_value(Some("t-donnees"), name, p))
}

fn cle1(name: &str, value: &str) -> Predicate {
    Predicate::Keys(vec![(name.to_owned(), value.to_owned())])
}

fn p_iface(name: &str) -> DataPath {
    entry(&root(), "interface", cle1("nom", name))
}

fn form_path(form: usize, a: &str, b: &str) -> DataPath {
    let r = root();
    match form {
        0 => r,
        1 => child(&p_iface(a), "mtu"),
        2 => entry(
            &r,
            "voisin",
            Predicate::Keys(vec![
                ("adresse".to_owned(), a.to_owned()),
                ("vrf".to_owned(), b.to_owned()),
            ]),
        ),
        3 => entry(&p_iface(a), "groupes", Predicate::DataValue(b.to_owned())),
        4 => p_iface(a),
        5 => p_iface(a).join(Step::simple(Some("t-aug"), "cout")),
        6 => entry(&r, "regle", cle1("seq", a)),
        _ => child(&entry(&r, "port", cle1("id", a)), "principal"),
    }
}

fn path_with(value: BoxedStrategy<String>) -> BoxedStrategy<DataPath> {
    (value.clone(), value, 0usize..8)
        .prop_map(|(a, b, form)| form_path(form, &a, &b))
        .boxed()
}

fn value_key_arbitrary() -> BoxedStrategy<String> {
    prop_oneof![
        "\\PC{0,8}",
        "[a-z'\"/\\\\\\]\\[ é€😀]{0,8}",
        Just(String::new()),
        Just("'\"".to_owned()),
    ]
    .boxed()
}

// ---------------------------------------------------------------- values

const LEAVES: &[&str] = &[
    "/t-donnees:racine/nom-hote",
    "/t-donnees:racine/actif",
    "/t-donnees:racine/interface/nom",
    "/t-donnees:racine/interface/description",
    "/t-donnees:racine/interface/mtu",
    "/t-donnees:racine/interface/etat",
    "/t-donnees:racine/interface/genre",
    "/t-donnees:racine/interface/vitesse",
    "/t-donnees:racine/interface/poids",
    "/t-donnees:racine/interface/drapeaux",
    "/t-donnees:racine/interface/boucle-locale",
    "/t-donnees:racine/interface/cle-publique",
    "/t-donnees:racine/interface/groupes",
    "/t-donnees:racine/interface/etiquettes",
    "/t-donnees:racine/interface/surveillance/seuil",
    "/t-donnees:racine/interface/surveillance/periode",
    "/t-donnees:racine/interface/compteurs/entrees",
    "/t-donnees:racine/interface/vlan",
    "/t-donnees:racine/interface/vlans",
    "/t-donnees:racine/interface/t-aug:cout",
    "/t-donnees:racine/voisin/vrf",
    "/t-donnees:racine/voisin/adresse",
    "/t-donnees:racine/voisin/poids",
    "/t-donnees:racine/regle/seq",
    "/t-donnees:racine/regle/action",
    "/t-donnees:racine/regle/commentaire",
    "/t-donnees:racine/port/id",
    "/t-donnees:racine/port/principal",
    "/t-donnees:racine/port/cible",
    "/t-donnees:racine/serveurs",
    "/t-donnees:racine/ports-libres",
];

fn lexical_text() -> BoxedStrategy<String> {
    prop_oneof![
        "[-+0-9]{0,6}",
        "[a-z]{0,6}",
        "[0-9]{0,3}\\.[0-9]{0,4}",
        "-?[0-9]{1,3}",
        (0u32..70000).prop_map(|n| n.to_string()),
        "t-(donnees|aug):[a-z-]{0,8}",
        "[abc ]{0,6}",
        "[A-Za-z0-9+/=*]{0,8}",
        "(true|false|TRUE)",
        "(active|inactive|auto)",
        "/t-donnees:racine/interface\\[nom='[a-z]{0,3}'\\]",
        "\\PC{0,10}",
    ]
    .boxed()
}

const INTEGERS: &[(&str, i128, i128)] = &[
    ("/t-donnees:racine/voisin/poids", 0, 255),
    ("/t-donnees:racine/interface/vlan", 0, 65_535),
    ("/t-donnees:racine/interface/mtu", 68, 9_216),
    ("/t-donnees:racine/regle/seq", 0, 4_294_967_295),
    (
        "/t-donnees:racine/interface/compteurs/entrees",
        0,
        18_446_744_073_709_551_615,
    ),
];

fn integer_drawn() -> BoxedStrategy<i128> {
    prop_oneof![
        any::<i128>(),
        -10i128..300,
        60i128..75,
        9_210i128..9_225,
        65_530i128..65_540,
        4_294_967_290i128..4_294_967_300,
        18_446_744_073_709_551_610i128..18_446_744_073_709_551_620,
    ]
    .boxed()
}

// ---------------------------------------------------------------- trees

#[derive(Debug, Clone)]
enum Mode {
    NoneValue,
    Access(u16),
    Trunk(Vec<u16>),
}

#[derive(Debug, Clone)]
struct Iface {
    name: String,
    mtu: Option<u16>,
    description: Option<String>,
    state: Option<bool>,
    weight: Option<i32>,
    flags: Option<u8>,
    iteration: bool,
    groups: Vec<String>,
    labels: Vec<String>,
    mode: Mode,
    watch: Option<(u8, Option<u16>)>,
    cost: Option<u32>,
}

#[derive(Debug, Clone)]
struct Rule {
    seq: u32,
    action: Option<bool>,
    comment: Option<String>,
}

#[derive(Debug, Clone)]
struct Neighbor {
    address: String,
    vrf: String,
    weight: Option<u8>,
}

#[derive(Debug, Clone)]
struct Port {
    id: u32,
    principal: Option<String>,
}

#[derive(Debug, Clone)]
struct Model {
    ifaces: Vec<Iface>,
    rules: Vec<Rule>,
    neighbors: Vec<Neighbor>,
    ports: Vec<Port>,
    servers: Vec<String>,
    free_list: Vec<u16>,
    host: Option<String>,
    active: Option<bool>,
}

fn dedup_by<T, K: Ord>(v: Vec<T>, key: impl Fn(&T) -> K) -> Vec<T> {
    let mut seen_items = BTreeSet::new();
    v.into_iter()
        .filter(|x| seen_items.insert(key(x)))
        .collect()
}

fn mode() -> BoxedStrategy<Mode> {
    prop_oneof![
        Just(Mode::NoneValue),
        any::<u16>().prop_map(Mode::Access),
        prop::collection::vec(any::<u16>(), 0..4).prop_map(Mode::Trunk),
    ]
    .boxed()
}

fn iface() -> BoxedStrategy<Iface> {
    let small = "[a-z0-9é€' ]{1,4}";
    let short = "[a-z]{1,3}";
    (
        (
            small,
            prop::option::of(68u16..=9216),
            prop::option::of("[a-z é]{0,10}"),
            prop::option::of(any::<bool>()),
            prop::option::of(-100_000i32..100_000),
            prop::option::of(0u8..8),
        ),
        (
            any::<bool>(),
            prop::collection::vec(short, 0..4),
            prop::collection::vec(short, 0..4),
            mode(),
            prop::option::of((any::<u8>(), prop::option::of(any::<u16>()))),
            prop::option::of(any::<u32>()),
        ),
    )
        .prop_map(
            |(
                (name, mtu, description, state, weight, flags),
                (iteration, groups, labels, mode, watch, cost),
            )| Iface {
                name,
                mtu,
                description,
                state,
                weight,
                flags,
                iteration,
                groups: dedup_by(groups, Clone::clone),
                labels,
                mode,
                watch,
                cost,
            },
        )
        .boxed()
}

fn model() -> BoxedStrategy<Model> {
    let short = "[a-z]{1,3}";
    (
        (
            prop::collection::vec(iface(), 0..=40),
            prop::collection::vec(
                (
                    any::<u32>(),
                    prop::option::of(any::<bool>()),
                    prop::option::of(short),
                ),
                0..=20,
            ),
            prop::collection::vec(("[0-9]{1,2}", "[a-c]", prop::option::of(any::<u8>())), 0..6),
            prop::collection::vec((any::<u32>(), prop::option::of(short)), 0..6),
        ),
        (
            prop::collection::vec(short, 0..4),
            prop::collection::vec(any::<u16>(), 0..5),
            prop::option::of("[a-z]{1,10}"),
            prop::option::of(any::<bool>()),
        ),
    )
        .prop_map(
            |((ifaces, rules, neighbors, ports), (servers, free_list, host, active))| Model {
                ifaces: dedup_by(ifaces, |i| i.name.clone()),
                rules: dedup_by(
                    rules
                        .into_iter()
                        .map(|(seq, action, comment)| Rule {
                            seq,
                            action,
                            comment,
                        })
                        .collect(),
                    |r| r.seq,
                ),
                neighbors: dedup_by(
                    neighbors
                        .into_iter()
                        .map(|(address, vrf, weight)| Neighbor {
                            address,
                            vrf,
                            weight,
                        })
                        .collect(),
                    |v| (v.address.clone(), v.vrf.clone()),
                ),
                ports: dedup_by(
                    ports
                        .into_iter()
                        .map(|(id, principal)| Port { id, principal })
                        .collect(),
                    |p| p.id,
                ),
                servers: dedup_by(servers, Clone::clone),
                free_list,
                host,
                active,
            },
        )
        .boxed()
}

fn text(a: &mut DataTree, path: &DataPath, t: &str) {
    succeeded(a.define_text(path, t), &path.to_string());
}

fn created(a: &mut DataTree, path: &DataPath) {
    succeeded(a.create(path), &path.to_string());
}

fn write_iface(a: &mut DataTree, f: &Iface) {
    let e = p_iface(&f.name);
    created(a, &e);
    if let Some(m) = f.mtu {
        text(a, &child(&e, "mtu"), &m.to_string());
    }
    if let Some(d) = &f.description {
        text(a, &child(&e, "description"), d);
    }
    if let Some(s) = f.state {
        text(a, &child(&e, "etat"), if s { "active" } else { "inactive" });
    }
    if let Some(m) = f.weight {
        let signed = if m < 0 { "-" } else { "" };
        let t = format!("{signed}{}.{:02}", m.abs() / 100, m.abs() % 100);
        text(a, &child(&e, "poids"), &t);
    }
    if let Some(masked) = f.flags {
        let names: Vec<&str> = ["a", "b", "c"]
            .iter()
            .enumerate()
            .filter(|(k, _)| masked & (1 << k) != 0)
            .map(|(_, n)| *n)
            .collect();
        text(a, &child(&e, "drapeaux"), &names.join(" "));
    }
    if f.iteration {
        created(a, &child(&e, "boucle-locale"));
    }
    for g in &f.groups {
        created(a, &entry(&e, "groupes", Predicate::DataValue(g.clone())));
    }
    for t in &f.labels {
        created(a, &entry(&e, "etiquettes", Predicate::DataValue(t.clone())));
    }
    match &f.mode {
        Mode::NoneValue => {}
        Mode::Access(v) => text(a, &child(&e, "vlan"), &v.to_string()),
        Mode::Trunk(vs) => {
            for v in vs {
                created(a, &entry(&e, "vlans", Predicate::DataValue(v.to_string())));
            }
        }
    }
    if let Some((threshold, period)) = f.watch {
        let s = child(&e, "surveillance");
        created(a, &s);
        text(a, &child(&s, "seuil"), &threshold.to_string());
        if let Some(p) = period {
            text(a, &child(&s, "periode"), &p.to_string());
        }
    }
    if let Some(c) = f.cost {
        text(
            a,
            &e.join(Step::simple(Some("t-aug"), "cout")),
            &c.to_string(),
        );
    }
}

fn build(m: &Model) -> DataTree {
    let mut a = DataTree::new(ctx());
    let r = root();
    if let Some(h) = &m.host {
        text(&mut a, &child(&r, "nom-hote"), h);
    }
    if let Some(b) = m.active {
        text(
            &mut a,
            &child(&r, "actif"),
            if b { "true" } else { "false" },
        );
    }
    for f in &m.ifaces {
        write_iface(&mut a, f);
    }
    for v in &m.neighbors {
        let e = entry(
            &r,
            "voisin",
            Predicate::Keys(vec![
                ("adresse".to_owned(), v.address.clone()),
                ("vrf".to_owned(), v.vrf.clone()),
            ]),
        );
        created(&mut a, &e);
        if let Some(p) = v.weight {
            text(&mut a, &child(&e, "poids"), &p.to_string());
        }
    }
    for g in &m.rules {
        let e = entry(&r, "regle", cle1("seq", &g.seq.to_string()));
        created(&mut a, &e);
        if let Some(b) = g.action {
            text(
                &mut a,
                &child(&e, "action"),
                if b { "accepter" } else { "refuser" },
            );
        }
        if let Some(c) = &g.comment {
            text(&mut a, &child(&e, "commentaire"), c);
        }
    }
    for p in &m.ports {
        let e = entry(&r, "port", cle1("id", &p.id.to_string()));
        created(&mut a, &e);
        if let Some(x) = &p.principal {
            text(&mut a, &child(&e, "principal"), x);
        }
    }
    for s in &m.servers {
        created(
            &mut a,
            &entry(&r, "serveurs", Predicate::DataValue(s.clone())),
        );
    }
    for v in &m.free_list {
        created(
            &mut a,
            &entry(&r, "ports-libres", Predicate::DataValue(v.to_string())),
        );
    }
    a
}

/// Replays each node of `a` (prefix order) in a fresh tree.
fn replay(a: &DataTree) -> DataTree {
    let mut b = DataTree::new(Arc::clone(a.schema()));
    for (path, v) in a.browse() {
        match v.value() {
            Some(DataValue::Empty) => {
                succeeded(b.create(&path), &path.to_string());
            }
            Some(val) => succeeded(b.define_leaf(&path, val.clone()), &path.to_string()),
            None => {
                if matches!(
                    v.schema().kind(),
                    NodeKind::Container { presence: true } | NodeKind::List
                ) {
                    succeeded(b.create(&path), &path.to_string());
                }
            }
        }
    }
    b
}

fn content(a: &DataTree) -> Vec<(String, Option<String>)> {
    a.browse()
        .map(|(c, v)| (c.to_string(), v.value().map(DataValue::canonical_form)))
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: RFC7950-9.1-MUST-2
    #[test]
    fn v15_prop_canonique_idempotente(
        path in prop::sample::select(LEAVES),
        t in lexical_text(),
    ) {
        let c = ctx();
        let n = succeeded(c.node(path), path);
        if let Ok(v) = DataValue::from_lexical(n, &t) {
            let canonical = v.canonical_form();
            let reread = DataValue::from_lexical(n, &canonical);
            prop_assert_eq!(reread.as_ref(), Ok(&v), "relecture de {:?} ({})", canonical, path);
            prop_assert_eq!(v.canonical_form(), canonical);
        }
    }

    // exigence: RFC7950-9.2.4-MUST-4
    #[test]
    fn v16_prop_entiers(i in integer_drawn()) {
        let c = ctx();
        for (path, min, max) in INTEGERS {
            let n = succeeded(c.node(path), path);
            let lu = DataValue::from_lexical(n, &i.to_string());
            if (*min..=*max).contains(&i) {
                match lu {
                    Ok(v) => prop_assert_eq!(v.canonical_form(), i.to_string()),
                    Err(e) => prop_assert!(false, "{} refusé pour {} : {:?}", i, path, e),
                }
            } else {
                prop_assert!(lu.is_err(), "{} accepté pour {}", i, path);
            }
        }
    }

    // exigence: RFC7950-9.13.2-MUST-1, RFC7950-9.13.2-MUST-2
    #[test]
    fn p09_prop_aller_retour(p in path_with(value_key_arbitrary())) {
        let t = p.to_string();
        prop_assert_eq!(DataPath::parse(&t), Ok(p.clone()), "texte {}", t);
    }

    // exigence: RFC7950-9.13-MUST-1
    #[test]
    fn p10_prop_ordre_total(
        a in path_with("[ab]{0,2}".boxed()),
        b in path_with("[ab]{0,2}".boxed()),
        c in path_with("[ab]{0,2}".boxed()),
    ) {
        if a <= b && b <= c {
            prop_assert!(a <= c);
        }
        if a <= b && b <= a {
            prop_assert_eq!(&a, &b);
        }
        prop_assert!(a <= b || b <= a);
        prop_assert_eq!(a.cmp(&b) == Ordering::Equal, a == b);
        prop_assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
        // The order does not change after a round trip through text.
        let a2 = DataPath::parse(&a.to_string());
        let b2 = DataPath::parse(&b.to_string());
        match (a2, b2) {
            (Ok(a2), Ok(b2)) => prop_assert_eq!(a2.cmp(&b2), a.cmp(&b)),
            (x, y) => prop_assert!(false, "analyse impossible : {:?} {:?}", x, y),
        }
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn a27_prop_reconstruction(m in model()) {
        let a = build(&m);
        let b = replay(&a);
        prop_assert_eq!(b.size(), a.size());
        prop_assert_eq!(content(&b), content(&a));
        prop_assert!(b == a);
        prop_assert_eq!(a.browse().count(), a.size());
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[test]
    fn a28_prop_insertion_systeme_indifferente(
        (m, order) in model().prop_flat_map(|m| {
            let ifaces = m.ifaces.clone();
            (Just(m), Just(ifaces).prop_shuffle())
        })
    ) {
        let a = build(&m);
        let mix = Model { ifaces: order, ..m.clone() };
        let b = build(&mix);
        prop_assert!(a == b);
        prop_assert_eq!(content(&a), content(&b));
        // Lists `ordered-by user`: a different order gives a different tree.
        if m.rules.len() >= 2 {
            let mut rules = m.rules.clone();
            rules.reverse();
            let c = build(&Model { rules, ..m.clone() });
            prop_assert!(a != c);
        }
    }

    // exigence: RFC7950-8.1-MUST-8
    #[test]
    fn a29_prop_choix(ops in prop::collection::vec((any::<bool>(), any::<u16>()), 1..12)) {
        let mut a = DataTree::new(ctx());
        let e = p_iface("a");
        let vlan = child(&e, "vlan");
        for (cas_acces, v) in &ops {
            if *cas_acces {
                text(&mut a, &vlan, &v.to_string());
            } else {
                created(&mut a, &entry(&e, "vlans", Predicate::DataValue(v.to_string())));
            }
        }
        let (last_access, last) = ops[ops.len() - 1];
        let entry_a = a.obtain(&e);
        prop_assert!(entry_a.is_some());
        let present_entries: Vec<DataValue> = entry_a
            .map(|v| {
                v.children()
                    .iter()
                    .filter(|x| x.name() == "vlans")
                    .filter_map(|x| x.value().cloned())
                    .collect()
            })
            .unwrap_or_default();
        if last_access {
            prop_assert_eq!(
                a.obtain(&vlan).and_then(|v| v.value().cloned()),
                Some(DataValue::Uint16(last))
            );
            prop_assert!(present_entries.is_empty());
        } else {
            prop_assert!(a.obtain(&vlan).is_none());
            let depuis_dernier_acces = ops
                .iter()
                .rev()
                .take_while(|(access, _)| !*access)
                .map(|(_, v)| *v)
                .collect::<BTreeSet<u16>>();
            let expected: Vec<DataValue> = depuis_dernier_acces
                .into_iter()
                .map(DataValue::Uint16)
                .collect();
            prop_assert_eq!(present_entries, expected);
        }
    }
}
