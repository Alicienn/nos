//! Properties (`proptest`) of the diff and the merge (WP114T, contract WP102).
//!
//! Each property is checked on two forms of tree pairs: `near` (B = A modified
//! by 1 to 8 operations) and `free` (A and B drawn independently). The test
//! module `t-data` / `t-aug` is invented (same text as WP112T). No `proptest-regressions/` file: a
//! regression case found becomes an ordinary test.

use std::collections::{BTreeSet, HashSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::diff::{ChangeKind, apply, diff};
use nos_data::merge::{
    DefaultOperation, Deletion, Edition, Insertion, NodeEdition, OperationKind, apply_edition,
};
use nos_data::path::{DataPath, Predicate};
use nos_data::tree::{DataTree, Position};
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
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

const ROOT: &str = "/t-donnees:racine";

/// Extraction that makes the test fail with a clear
/// message (helpers outside `#[test]` may not use `unwrap`).
trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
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

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ContextBuilder::new()
            .add_module_text(T_DATA, FormatSource::Yang)
            .expected()
            .add_module_text(T_AUG, FormatSource::Yang)
            .expected()
            .compile()
            .expected();
        Arc::new(c)
    })
    .clone()
}

fn p(text: &str) -> DataPath {
    DataPath::parse(text).expected()
}

fn i(n: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{n}']")
}

fn r(k: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{k}']")
}

fn g(n: &str, v: &str) -> String {
    format!("{}/groupes[.='{v}']", i(n))
}

fn mtu_of(n: &str) -> String {
    format!("{}/mtu", i(n))
}

fn empty() -> DataTree {
    DataTree::new(ctx())
}

fn text(a: &mut DataTree, path: &str, t: &str) {
    a.define_text(&p(path), t).expected();
}

fn create(a: &mut DataTree, path: &str) {
    a.create(&p(path)).expected();
}

fn failure<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

/// Key (or leaf) values of the children `name` of `parent`, in tree order.
fn order(a: &DataTree, parent: &str, name: &str) -> Vec<String> {
    let Some(v) = a.obtain(&p(parent)) else {
        return Vec::new();
    };
    v.children()
        .iter()
        .filter(|e| e.name() == name)
        .map(|e| match e.step().predicate {
            Predicate::Keys(c) => c.into_iter().map(|(_, x)| x).collect::<Vec<_>>().join("/"),
            Predicate::DataValue(s) => s,
            Predicate::NoneValue => String::new(),
        })
        .collect()
}

fn distinct_items<T: Clone + Ord>(xs: &[T]) -> Vec<T> {
    let mut seen_items = BTreeSet::new();
    xs.iter()
        .filter(|x| seen_items.insert((*x).clone()))
        .cloned()
        .collect()
}

// --- Tree generator ---

#[derive(Debug, Clone)]
enum ChoiceCase {
    NoneValue,
    Access(u16),
    Trunk(Vec<u16>),
}

#[derive(Debug, Clone)]
struct SpecIf {
    name: u8,
    mtu: Option<u16>,
    description: Option<String>,
    groups: Vec<u8>,
    labels: Vec<u8>,
    case: ChoiceCase,
    watch: Option<Option<u8>>,
    cost: Option<u32>,
}

#[derive(Debug, Clone)]
struct TreeSpec {
    host_name: Option<String>,
    active: Option<bool>,
    interfaces: Vec<SpecIf>,
    rules: Vec<(u32, Option<bool>)>,
}

fn case_choice() -> impl Strategy<Value = ChoiceCase> {
    prop_oneof![
        Just(ChoiceCase::NoneValue),
        (1u16..100).prop_map(ChoiceCase::Access),
        prop::collection::vec(1u16..100, 1..=4).prop_map(ChoiceCase::Trunk),
    ]
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        0u8..24,
        prop::option::of(68u16..=9216),
        prop::option::of("[a-z]{0,10}"),
        prop::collection::vec(0u8..12, 0..=8),
        prop::collection::vec(0u8..12, 0..=6),
        case_choice(),
        prop::option::of(prop::option::of(any::<u8>())),
        prop::option::of(any::<u32>()),
    )
        .prop_map(
            |(name, mtu, description, groups, labels, case, watch, cost)| SpecIf {
                name,
                mtu,
                description,
                groups,
                labels,
                case,
                watch,
                cost,
            },
        )
}

fn spec_tree() -> impl Strategy<Value = TreeSpec> {
    (
        prop::option::of("[a-z]{1,8}"),
        prop::option::of(any::<bool>()),
        prop::collection::vec(spec_if(), 0..=30),
        prop::collection::vec((1u32..=20, prop::option::of(any::<bool>())), 0..=15),
    )
        .prop_map(|(host_name, active, interfaces, rules)| TreeSpec {
            host_name,
            active,
            interfaces,
            rules,
        })
}

fn fill(a: &mut DataTree, f: &SpecIf, inverse: bool) {
    let n = format!("e{}", f.name);
    create(a, &i(&n));
    if let Some(m) = f.mtu {
        text(a, &mtu_of(&n), &m.to_string());
    }
    if let Some(d) = &f.description {
        text(a, &format!("{}/description", i(&n)), d);
    }
    for gp in distinct_items(&f.groups) {
        let v = format!("g{gp}");
        text(a, &g(&n, &v), &v);
    }
    let mut tag = distinct_items(&f.labels);
    if inverse {
        tag.reverse();
    }
    for e in tag {
        let v = format!("s{e}");
        text(a, &format!("{}/etiquettes[.='{v}']", i(&n)), &v);
    }
    match &f.case {
        ChoiceCase::NoneValue => {}
        ChoiceCase::Access(v) => text(a, &format!("{}/vlan", i(&n)), &v.to_string()),
        ChoiceCase::Trunk(vs) => {
            let mut vlans = distinct_items(vs);
            if inverse {
                vlans.reverse();
            }
            for v in vlans {
                text(a, &format!("{}/vlans[.='{v}']", i(&n)), &v.to_string());
            }
        }
    }
    match f.watch {
        None => {}
        Some(None) => create(a, &format!("{}/surveillance", i(&n))),
        Some(Some(s)) => text(a, &format!("{}/surveillance/seuil", i(&n)), &s.to_string()),
    }
    if let Some(c) = f.cost {
        text(a, &format!("{}/t-aug:cout", i(&n)), &c.to_string());
    }
}

/// Builds the tree of the specification; `inverse` changes the insertion
/// order of the lists `ordered-by system` (the resulting tree is equal).
fn build(s: &TreeSpec, inverse: bool) -> DataTree {
    let mut a = empty();
    if let Some(h) = &s.host_name {
        text(&mut a, &format!("{ROOT}/nom-hote"), h);
    }
    if let Some(x) = s.active {
        text(
            &mut a,
            &format!("{ROOT}/actif"),
            if x { "true" } else { "false" },
        );
    }
    let mut seen_items = BTreeSet::new();
    let mut ifs: Vec<&SpecIf> = s
        .interfaces
        .iter()
        .filter(|f| seen_items.insert(f.name))
        .collect();
    if inverse {
        ifs.reverse();
    }
    for f in ifs {
        fill(&mut a, f, inverse);
    }
    let mut views = BTreeSet::new();
    for (k, action) in &s.rules {
        if !views.insert(*k) {
            continue;
        }
        create(&mut a, &r(*k));
        if let Some(x) = action {
            text(
                &mut a,
                &format!("{}/action", r(*k)),
                if *x { "accepter" } else { "refuser" },
            );
        }
    }
    a
}

// --- Operations that move from A to a close B ---

#[derive(Debug, Clone)]
enum Op {
    Mtu(usize, u16),
    AddIf(u8, u16),
    DeleteIf(usize),
    Moved(usize, usize, u8),
    AddRule(u32),
    DeleteRule(usize),
    RuleAction(usize, bool),
    Toggle(usize, bool, u16),
    Presence(usize, bool),
    HostName(Option<String>),
    Group(usize, u8, u8),
}

fn op_strat() -> impl Strategy<Value = Op> {
    prop_oneof![
        (any::<usize>(), 68u16..=9216).prop_map(|(s, v)| Op::Mtu(s, v)),
        (0u8..24, 68u16..=9216).prop_map(|(n, v)| Op::AddIf(n, v)),
        any::<usize>().prop_map(Op::DeleteIf),
        (any::<usize>(), any::<usize>(), 0u8..3).prop_map(|(a, b, m)| Op::Moved(a, b, m)),
        (1u32..=20).prop_map(Op::AddRule),
        any::<usize>().prop_map(Op::DeleteRule),
        (any::<usize>(), any::<bool>()).prop_map(|(s, x)| Op::RuleAction(s, x)),
        (any::<usize>(), any::<bool>(), 1u16..100).prop_map(|(s, t, v)| Op::Toggle(s, t, v)),
        (any::<usize>(), any::<bool>()).prop_map(|(s, o)| Op::Presence(s, o)),
        prop::option::of("[a-z]{1,8}").prop_map(Op::HostName),
        (any::<usize>(), 0u8..12, 0u8..3).prop_map(|(s, v, m)| Op::Group(s, v, m)),
    ]
}

fn choose(xs: &[String], s: usize) -> Option<&String> {
    if xs.is_empty() {
        None
    } else {
        xs.get(s % xs.len())
    }
}

/// Applies one operation, best effort: an operation with no target (empty list) does nothing.
fn operation(a: &mut DataTree, o: &Op) {
    let ifs = order(a, ROOT, "interface");
    let rs = order(a, ROOT, "regle");
    match o {
        Op::Mtu(s, v) => {
            if let Some(n) = choose(&ifs, *s) {
                let _ = a.define_leaf(&p(&mtu_of(n)), DataValue::Uint16(*v));
            }
        }
        Op::AddIf(n, v) => {
            let _ = a.define_leaf(&p(&mtu_of(&format!("e{n}"))), DataValue::Uint16(*v));
        }
        Op::DeleteIf(s) => {
            if let Some(n) = choose(&ifs, *s) {
                let _ = a.delete(&p(&i(n)));
            }
        }
        Op::Moved(s1, s2, m) => {
            if let (Some(k), Some(other)) = (choose(&rs, *s1), choose(&rs, *s2)) {
                let position = match (*m, k == other) {
                    (0, _) => Position::First,
                    (2, false) => {
                        Position::Before(Predicate::Keys(vec![("seq".to_owned(), other.clone())]))
                    }
                    _ => Position::Last,
                };
                let _ = a.place(&p(&format!("{ROOT}/regle[seq='{k}']")), position);
            }
        }
        Op::AddRule(k) => {
            let _ = a.create(&p(&r(*k)));
        }
        Op::DeleteRule(s) => {
            if let Some(k) = choose(&rs, *s) {
                let _ = a.delete(&p(&format!("{ROOT}/regle[seq='{k}']")));
            }
        }
        Op::RuleAction(s, x) => {
            if let Some(k) = choose(&rs, *s) {
                let _ = a.define_text(
                    &p(&format!("{ROOT}/regle[seq='{k}']/action")),
                    if *x { "accepter" } else { "refuser" },
                );
            }
        }
        Op::Toggle(s, trunk, v) => {
            if let Some(n) = choose(&ifs, *s) {
                let path = if *trunk {
                    format!("{}/vlans[.='{v}']", i(n))
                } else {
                    format!("{}/vlan", i(n))
                };
                let _ = a.define_leaf(&p(&path), DataValue::Uint16(*v));
            }
        }
        Op::Presence(s, on) => {
            if let Some(n) = choose(&ifs, *s) {
                let path = p(&format!("{}/surveillance", i(n)));
                if *on {
                    let _ = a.create(&path);
                } else {
                    let _ = a.delete(&path);
                }
            }
        }
        Op::HostName(Some(h)) => {
            let _ = a.define_text(&p(&format!("{ROOT}/nom-hote")), h);
        }
        Op::HostName(None) => {
            let _ = a.delete(&p(&format!("{ROOT}/nom-hote")));
        }
        Op::Group(s, v, m) => {
            if let Some(n) = choose(&ifs, *s) {
                let val = format!("g{v}");
                let path = p(&g(n, &val));
                let _ = match *m {
                    0 => a.define_leaf(&path, DataValue::Chain(val)),
                    1 => a.place(&path, Position::Last),
                    _ => a.place(&path, Position::First),
                };
            }
        }
    }
}

/// One draw: three tree specifications and two operation sequences.
#[derive(Debug, Clone)]
struct Case {
    s1: TreeSpec,
    s2: TreeSpec,
    s3: TreeSpec,
    ops1: Vec<Op>,
    ops2: Vec<Op>,
}

fn case() -> impl Strategy<Value = Case> {
    (
        spec_tree(),
        spec_tree(),
        spec_tree(),
        prop::collection::vec(op_strat(), 1..=8),
        prop::collection::vec(op_strat(), 1..=8),
    )
        .prop_map(|(s1, s2, s3, ops1, ops2)| Case {
            s1,
            s2,
            s3,
            ops1,
            ops2,
        })
}

fn modified(a: &DataTree, ops: &[Op]) -> DataTree {
    let mut b = a.clone();
    for o in ops {
        operation(&mut b, o);
    }
    b
}

impl Case {
    /// B = A modified by 1 to 8 operations.
    fn near(&self) -> (DataTree, DataTree) {
        let a = build(&self.s1, false);
        let b = modified(&a, &self.ops1);
        (a, b)
    }

    /// A and B drawn independently.
    fn free(&self) -> (DataTree, DataTree) {
        (build(&self.s1, false), build(&self.s2, false))
    }

    fn trio_near(&self) -> [DataTree; 3] {
        let a = build(&self.s1, false);
        let b = modified(&a, &self.ops1);
        let c = modified(&b, &self.ops2);
        [a, b, c]
    }

    fn trio_free(&self) -> [DataTree; 3] {
        [
            build(&self.s1, false),
            build(&self.s2, false),
            build(&self.s3, false),
        ]
    }
}

// --- Drawn edits (Q09, Q10) ---

#[derive(Debug, Clone)]
enum Item {
    Mtu(u8, u16, u8),
    HostName(String, u8),
    Rule(u32, u8, bool),
    Label(u8, u8, u8),
    Vlan(u8, bool, u16, u8),
}

fn item() -> impl Strategy<Value = Item> {
    prop_oneof![
        (0u8..24, 68u16..=9216, 0u8..3).prop_map(|(n, v, o)| Item::Mtu(n, v, o)),
        ("[a-z]{1,8}", 0u8..3).prop_map(|(s, o)| Item::HostName(s, o)),
        (1u32..=20, 0u8..3, any::<bool>()).prop_map(|(k, o, x)| Item::Rule(k, o, x)),
        (0u8..24, 0u8..12, 0u8..3).prop_map(|(n, e, o)| Item::Label(n, e, o)),
        (0u8..24, any::<bool>(), 1u16..100, 0u8..3).prop_map(|(n, t, v, o)| Item::Vlan(n, t, v, o)),
    ]
}

/// 0: no operation; 1: `merge`; 2: `replace`. Never `create`, `delete` nor `insert`.
fn code_operation(c: u8) -> Option<OperationKind> {
    match c {
        0 => None,
        1 => Some(OperationKind::Merge),
        _ => Some(OperationKind::Replacement),
    }
}

/// Adds the element to the edit; a duplicate path is ignored.
fn add_item(e: &mut Edition, it: &Item) {
    match it {
        Item::Mtu(n, v, o) => {
            let _ = e.add(
                &p(&mtu_of(&format!("e{n}"))),
                code_operation(*o),
                Some(DataValue::Uint16(*v)),
                None,
            );
        }
        Item::HostName(s, o) => {
            let _ = e.add(
                &p(&format!("{ROOT}/nom-hote")),
                code_operation(*o),
                Some(DataValue::Chain(s.clone())),
                None,
            );
        }
        Item::Rule(k, o, avec_action) => {
            let _ = e.add(&p(&r(*k)), code_operation(*o), None, None);
            if *avec_action {
                let _ = e.add(
                    &p(&format!("{}/action", r(*k))),
                    None,
                    Some(DataValue::Enumeration("accepter".to_owned())),
                    None,
                );
            }
        }
        Item::Label(n, x, o) => {
            let v = format!("s{x}");
            let _ = e.add(
                &p(&format!("{}/etiquettes[.='{v}']", i(&format!("e{n}")))),
                code_operation(*o),
                Some(DataValue::Chain(v)),
                None,
            );
        }
        Item::Vlan(n, trunk, v, o) => {
            let name = format!("e{n}");
            let path = if *trunk {
                format!("{}/vlans[.='{v}']", i(&name))
            } else {
                format!("{}/vlan", i(&name))
            };
            let _ = e.add(
                &p(&path),
                code_operation(*o),
                Some(DataValue::Uint16(*v)),
                None,
            );
        }
    }
}

// --- Properties ---

fn q01(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    let mut c = a.clone();
    apply(&mut c, &d).map_err(failure)?;
    prop_assert_eq!(&c, b);
    prop_assert_eq!(c.size(), b.size());
    Ok(())
}

fn q02(a: &DataTree, b: &DataTree, remove: bool) -> Result<(), TestCaseError> {
    let s = if remove {
        Deletion::Remove
    } else {
        Deletion::Delete
    };
    let d = diff(a, b).map_err(failure)?;
    let mut c = a.clone();
    apply_edition(&mut c, &d.in_revision(s), DefaultOperation::Merge).map_err(failure)?;
    prop_assert_eq!(&c, b);
    prop_assert_eq!(c.size(), b.size());
    Ok(())
}

fn q03(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    prop_assert_eq!(d.is_empty(), a == b);
    prop_assert_eq!(d.changes().is_empty(), d.is_empty());
    prop_assert!(diff(a, a).map_err(failure)?.is_empty());
    Ok(())
}

fn q04(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    let di = diff(b, a).map_err(failure)?;
    prop_assert_eq!(d.inverse(), di);
    let mut c = b.clone();
    apply(&mut c, &d.inverse()).map_err(failure)?;
    prop_assert_eq!(&c, a);
    Ok(())
}

fn q05(c: &Case) -> Result<(), TestCaseError> {
    let a = build(&c.s1, false);
    let a2 = build(&c.s1, true);
    prop_assert_eq!(&a, &a2);
    for b in [c.near().1, c.free().1] {
        let d1 = diff(&a, &b).map_err(failure)?;
        let d2 = diff(&a2, &b).map_err(failure)?;
        prop_assert_eq!(d1.changes(), d2.changes());
        let e1 = diff(&b, &a).map_err(failure)?;
        let e2 = diff(&b, &a2).map_err(failure)?;
        prop_assert_eq!(e1.changes(), e2.changes());
    }
    Ok(())
}

fn lcs(x: &[String], y: &[String]) -> usize {
    let mut t = vec![vec![0usize; y.len() + 1]; x.len() + 1];
    for (ix, example) in x.iter().enumerate() {
        for (iy, ey) in y.iter().enumerate() {
            t[ix + 1][iy + 1] = if example == ey {
                t[ix][iy] + 1
            } else {
                t[ix][iy + 1].max(t[ix + 1][iy])
            };
        }
    }
    t[x.len()][y.len()]
}

/// Common entries minus the length of the longest common subsequence of the two orders.
fn moves_expected(order_a: &[String], order_b: &[String]) -> usize {
    let sa: Vec<String> = order_a
        .iter()
        .filter(|x| order_b.contains(x))
        .cloned()
        .collect();
    let sb: Vec<String> = order_b
        .iter()
        .filter(|x| order_a.contains(x))
        .cloned()
        .collect();
    sa.len() - lcs(&sa, &sb)
}

fn q06(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    let count = |parent: &str, name: &str| {
        let parent = p(parent);
        d.changes()
            .iter()
            .filter(|c| {
                matches!(c.kind, ChangeKind::Moved { .. })
                    && c.path.parent().as_ref() == Some(&parent)
                    && c.path.last_step().map(|e| e.name.as_str()) == Some(name)
            })
            .count()
    };
    prop_assert_eq!(
        count(ROOT, "regle"),
        moves_expected(&order(a, ROOT, "regle"), &order(b, ROOT, "regle"))
    );
    let ifs_b = order(b, ROOT, "interface");
    for n in order(a, ROOT, "interface") {
        if ifs_b.contains(&n) {
            let parent = i(&n);
            prop_assert_eq!(
                count(&parent, "groupes"),
                moves_expected(&order(a, &parent, "groupes"), &order(b, &parent, "groupes"))
            );
        }
    }
    Ok(())
}

fn prefix_strict(x: &DataPath, y: &DataPath) -> bool {
    x.steps().len() < y.steps().len() && y.steps().starts_with(x.steps())
}

fn q07(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    let all: Vec<DataPath> = d.changes().iter().map(|c| c.path.clone()).collect();
    for c in d.changes() {
        if matches!(
            c.kind,
            ChangeKind::Created { .. } | ChangeKind::Deleted { .. }
        ) {
            for other in &all {
                prop_assert!(
                    !prefix_strict(&c.path, other),
                    "{} est un descendant de {}",
                    other,
                    c.path
                );
            }
        }
    }
    let unique_constraints: HashSet<&DataPath> = all.iter().collect();
    prop_assert_eq!(unique_constraints.len(), all.len());
    let touches = d.touched_paths();
    prop_assert!(touches.windows(2).all(|w| w[0] < w[1]));
    prop_assert_eq!(touches.len(), all.len());
    prop_assert!(touches.iter().all(|t| unique_constraints.contains(t)));
    Ok(())
}

struct Contexte08 {
    touches: HashSet<DataPath>,
    ancestors: HashSet<DataPath>,
    created_items: Vec<DataPath>,
    modifies: HashSet<DataPath>,
}

impl Contexte08 {
    fn on_path(&self, c: &DataPath) -> bool {
        self.touches.contains(c) || self.ancestors.contains(c)
    }

    fn sub_created(&self, c: &DataPath) -> bool {
        self.created_items
            .iter()
            .any(|created| c.steps().starts_with(created.steps()))
    }
}

fn is_key_of(parent: &DataPath, n: &DataPath) -> bool {
    let direct = n.parent().as_ref() == Some(parent);
    let key_name = match (parent.last_step(), n.last_step()) {
        (Some(pa), Some(e)) => match &pa.predicate {
            Predicate::Keys(cs) => cs.iter().any(|(k, _)| *k == e.name),
            _ => false,
        },
        _ => false,
    };
    direct && key_name
}

fn traverse(
    c: &Contexte08,
    parent: Option<&DataPath>,
    n: &NodeEdition,
    seen_items: &mut HashSet<DataPath>,
) -> Result<(), TestCaseError> {
    seen_items.insert(n.path.clone());
    let key = parent.is_some_and(|pa| is_key_of(pa, &n.path) && c.on_path(pa));
    let in_place = c.on_path(&n.path) || c.sub_created(&n.path) || key;
    prop_assert!(in_place, "nœud en trop dans l'édition : {}", n.path);
    if n.value.is_some() && !c.sub_created(&n.path) {
        let deletion = matches!(
            n.operation,
            Some(OperationKind::Erasure | OperationKind::Removal)
        );
        prop_assert!(
            key || c.modifies.contains(&n.path) || (deletion && c.touches.contains(&n.path)),
            "feuille avec valeur en trop dans l'édition : {}",
            n.path
        );
    }
    for e in &n.children {
        traverse(c, Some(&n.path), e, seen_items)?;
    }
    Ok(())
}

fn q08(a: &DataTree, b: &DataTree) -> Result<(), TestCaseError> {
    let d = diff(a, b).map_err(failure)?;
    let e = d.in_revision(Deletion::Delete);
    let touches: HashSet<DataPath> = d.touched_paths().into_iter().collect();
    let mut ancestors = HashSet::new();
    for t in &touches {
        let mut current = t.parent();
        while let Some(x) = current {
            if x.is_root() {
                break;
            }
            current = x.parent();
            ancestors.insert(x);
        }
    }
    let created_items = d
        .changes()
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Created { .. }))
        .map(|c| c.path.clone())
        .collect();
    let modifies = d
        .changes()
        .iter()
        .filter(|c| {
            // An entry moved within a leaf-list carries its value (E3).
            matches!(
                c.kind,
                ChangeKind::ModifiedValue { .. } | ChangeKind::Moved { .. }
            )
        })
        .map(|c| c.path.clone())
        .collect();
    let ctx08 = Contexte08 {
        touches,
        ancestors,
        created_items,
        modifies,
    };
    let mut seen_items = HashSet::new();
    for root in &e.roots {
        traverse(&ctx08, None, root, &mut seen_items)?;
    }
    for t in &ctx08.touches {
        prop_assert!(
            seen_items.contains(t),
            "chemin touché absent de l'édition : {}",
            t
        );
    }
    Ok(())
}

fn q09(a: &DataTree, items: &[Item], replacement: bool) -> Result<(), TestCaseError> {
    let mut e = Edition::new_value(ctx());
    for it in items {
        add_item(&mut e, it);
    }
    let default_value = if replacement {
        DefaultOperation::Replacement
    } else {
        DefaultOperation::Merge
    };
    let mut item = a.clone();
    apply_edition(&mut item, &e, default_value).map_err(failure)?;
    let mut two = item.clone();
    apply_edition(&mut two, &e, default_value).map_err(failure)?;
    prop_assert_eq!(&two, &item);
    prop_assert_eq!(two.size(), item.size());
    Ok(())
}

fn q10(a: &DataTree, items: &[Item], pos: usize, kind: u8) -> Result<(), TestCaseError> {
    let mut a = a.clone();
    text(&mut a, &mtu_of("zz"), "1500");
    let k = pos % (items.len() + 1);
    let mut e = Edition::new_value(ctx());
    for it in &items[..k] {
        add_item(&mut e, it);
    }
    let (label, addition) = match kind % 3 {
        0 => (
            "data-exists",
            e.add(&p(&i("zz")), Some(OperationKind::Creation), None, None),
        ),
        1 => (
            "data-missing",
            e.add(&p(&i("qq")), Some(OperationKind::Erasure), None, None),
        ),
        _ => (
            "bad-attribute",
            e.add(
                &p(&r(777)),
                None,
                None,
                Some(Insertion {
                    position: Position::Before(Predicate::Keys(vec![(
                        "seq".to_owned(),
                        "998".to_owned(),
                    )])),
                }),
            ),
        ),
    };
    addition.map_err(failure)?;
    for it in &items[k..] {
        add_item(&mut e, it);
    }
    let prior = a.clone();
    let outcome = apply_edition(&mut a, &e, DefaultOperation::Merge);
    prop_assert!(outcome.is_err(), "l'édition invalide a été acceptée");
    if let Err(err) = outcome {
        prop_assert_eq!(err.netconf_label(), label);
    }
    prop_assert_eq!(&a, &prior);
    prop_assert_eq!(a.size(), prior.size());
    Ok(())
}

fn q11(a: &DataTree, b: &DataTree, c: &DataTree) -> Result<(), TestCaseError> {
    let d1 = diff(a, b).map_err(failure)?;
    let d2 = diff(b, c).map_err(failure)?;
    let mut x = a.clone();
    apply(&mut x, &d1).map_err(failure)?;
    apply(&mut x, &d2).map_err(failure)?;
    prop_assert_eq!(&x, c);
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_appliquer_diff_donne_b(c in case()) {
        let (a, b) = c.near();
        q01(&a, &b)?;
        let (a, b) = c.free();
        q01(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1
    #[test]
    fn prop_edition_du_diff_donne_b(c in case(), remove in any::<bool>()) {
        let (a, b) = c.near();
        q02(&a, &b, remove)?;
        let (a, b) = c.free();
        q02(&a, &b, remove)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_vide_ssi_egaux(c in case()) {
        let (a, b) = c.near();
        q03(&a, &b)?;
        let (a, b) = c.free();
        q03(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_inverse(c in case()) {
        let (a, b) = c.near();
        q04(&a, &b)?;
        let (a, b) = c.free();
        q04(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_deterministe(c in case()) {
        q05(&c)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2, RFC7950-7.8.6-MUST-1
    #[test]
    fn prop_deplacements_minimaux(c in case()) {
        let (a, b) = c.near();
        q06(&a, &b)?;
        let (a, b) = c.free();
        q06(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_pas_de_redondance(c in case()) {
        let (a, b) = c.near();
        q07(&a, &b)?;
        let (a, b) = c.free();
        q07(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1
    #[test]
    fn prop_edition_minimale(c in case()) {
        let (a, b) = c.near();
        q08(&a, &b)?;
        let (a, b) = c.free();
        q08(&a, &b)?;
            prop_assert_eq!(a.is_empty(), a.size() == 0);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_fusion_idempotente(
        c in case(),
        items in prop::collection::vec(item(), 0..=12),
        replacement in any::<bool>()
    ) {
        q09(&c.near().0, &items, replacement)?;
        q09(&c.free().1, &items, replacement)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2, BRIEF-TEST-3
    #[test]
    fn prop_atomicite(
        c in case(),
        items in prop::collection::vec(item(), 0..=12),
        pos in any::<usize>(),
        kind in 0u8..3
    ) {
        q10(&c.near().0, &items, pos, kind)?;
        q10(&c.free().1, &items, pos, kind)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_composition(c in case()) {
        let [a, b, x] = c.trio_near();
        q11(&a, &b, &x)?;
        let [a, b, x] = c.trio_free();
        q11(&a, &b, &x)?;
            prop_assert!(c.ops1.len() <= 8 && c.ops2.len() <= 8);
}
}
