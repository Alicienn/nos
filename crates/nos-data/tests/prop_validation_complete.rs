//! Tests de propriétés (WP211T) : validation complète de `nos_data::validation` (contrat WP201) :
//! égalité entre validation partielle et complète (V6), déterminisme, tri sans doublon, suppressions
//! automatiques. Le modèle `example-vc` est le même que dans `validation_complete.rs`.
//!
//! Les arbres valides sont construits **par construction** (un plan « réparé » : `mtu` au moins 576,
//! `serial` distincts, `leafref` vers des cibles existantes, `when` vrais...) ; la propriété garde
//! aussi `prop_assume!(validate_complete(..).is_ok())` pour ne jamais tester la précondition à faux.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_data::errors::ValidationKind;
use nos_data::validation::{
    OptionsValidationComplete, apply_deletions, validate_complete, validate_modifications,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const EXAMPLE_VC: &str = r#"
module ex-vc {
  yang-version 1.1; namespace "urn:nos:test:vc"; prefix vc;
  container conf {
    leaf plafond { type uint16; }
    leaf lien-zone { type leafref { path "/conf/machine/zone"; } }
    list interface {
      key name;
      unique "serial site";
      must "not(mtu) or mtu >= 576" { error-message "mtu trop petit"; error-app-tag "mtu-min"; }
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf ref { type leafref { path "/conf/interface/name"; require-instance true; } }
      leaf ref-libre { type leafref { path "/conf/interface/name"; require-instance false; } }
      leaf serial { type string; }
      leaf site { type string; }
      leaf limite { type uint16;
        must "not(/conf/plafond) or . <= /conf/plafond" { error-message "limite au-dessus du plafond"; } }
      leaf debit { type uint32; when "../mtu > 1000"; }
      container opt { presence "opt"; when "../debit"; leaf x { type string; mandatory true; } leaf y { type string; } }
      choice mode { mandatory true;
        case a { leaf a1 { type string; } }
        case b { leaf b1 { type string; } } }
      choice transport {
        case tcp { when "mtu > 1000"; leaf tcp1 { type uint16; } leaf tcp2 { type uint16; } }
        case udp { leaf udp1 { type uint16; } } }
    }
    list machine { key id; unique "serial zone";
      leaf id { type string; } leaf serial { type string; } leaf zone { type string; default "z0"; } }
    list vlan { key id; min-elements 1; max-elements 3; leaf id { type uint16; } }
    leaf-list tag { type string; }
    leaf-list ref-tag { type leafref { path "../tag"; } }
    container verif { must "../plafond"; leaf v { type string; } }
    container grp { leaf g { type string; when "/conf/plafond > 5"; } }
    container etat { config false; must "compteur < 10"; leaf compteur { type uint32; } }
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
            ContextBuilder::new().add_module_text(EXAMPLE_VC, FormatSource::Yang),
            "module de test",
        );
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&cur_path(path)), path);
}

fn removes(a: &mut DataTree, path: &str) {
    succeeded(a.delete(&cur_path(path)), path);
}

fn name(n: u8) -> String {
    format!("e{n}")
}

fn i(n: u8) -> String {
    format!("/ex-vc:conf/interface[name='{}']", name(n))
}

// Plan d'un arbre ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entry {
    mtu: Option<u16>,
    /// 0 : aucun cas ; 1 : `a1` ; 2 : `b1`.
    mode: u8,
    serial: Option<u8>,
    site: Option<u8>,
    reference: Option<u8>,
    limit: Option<u16>,
    throughput: Option<u32>,
    /// 0 : `opt` absent ; 1 : `opt/x` ; 2 : `opt/y` ; 3 : les deux.
    opt: u8,
    tcp: bool,
    udp: bool,
}

#[derive(Debug, Clone)]
struct Plan {
    entries: BTreeMap<u8, Entry>,
    vlans: BTreeSet<u8>,
    tags: BTreeSet<u8>,
    ref_tags: BTreeSet<u8>,
    cap: Option<u16>,
    grp: bool,
}

fn entry() -> impl Strategy<Value = Entry> {
    (
        prop::option::of(prop_oneof![100u16..600, 576u16..2000]),
        0u8..3,
        prop::option::of(0u8..2),
        prop::option::of(0u8..2),
        prop::option::of(0u8..7),
        prop::option::of(0u16..200),
        prop::option::of(1u32..1000),
        0u8..4,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(mtu, mode, serial, site, reference, limit, throughput, opt, tcp, udp)| Entry {
                mtu,
                mode,
                serial,
                site,
                reference,
                limit,
                throughput,
                opt,
                tcp,
                udp,
            },
        )
}

/// Plan quelconque : toutes les violations du modèle sont possibles.
fn plan_arbitrary() -> impl Strategy<Value = Plan> {
    (
        prop::collection::btree_map(0u8..5, entry(), 0..5),
        prop::collection::btree_set(1u8..8, 0..6),
        prop::collection::btree_set(0u8..4, 0..4),
        prop::collection::btree_set(0u8..5, 0..4),
        prop::option::of(0u16..200),
        any::<bool>(),
    )
        .prop_map(|(entries, vlans, tags, ref_tags, cap, grp)| Plan {
            entries,
            vlans,
            tags,
            ref_tags,
            cap,
            grp,
        })
}

/// Répare un plan pour qu'il soit valide : chaque règle du modèle est satisfaite par construction.
fn repair(mut p: Plan) -> Plan {
    let names: BTreeSet<u8> = p.entries.keys().copied().collect();
    for (idx, e) in p.entries.iter_mut() {
        e.mtu = e.mtu.map(|m| 576 + m % 1400);
        if e.mode == 0 {
            e.mode = 1;
        }
        // `serial` distinct par entrée : `unique` est satisfait.
        e.serial = e.serial.map(|_| *idx);
        e.reference = e.reference.filter(|r| names.contains(r));
        e.limit = match (p.cap, e.limit) {
            (Some(pl), Some(l)) => Some(l % (pl.max(1))),
            (_, l) => l,
        };
        let when_true = e.mtu.is_some_and(|m| m > 1000);
        if !when_true {
            e.throughput = None;
            e.tcp = false;
        }
        if e.throughput.is_none() {
            e.opt = 0;
        } else {
            // `x` est obligatoire dès que le `when` de `opt` est vrai : toujours présent.
            e.opt |= 1;
        }
    }
    if p.vlans.is_empty() {
        p.vlans.insert(1);
    }
    while p.vlans.len() > 3 {
        p.vlans.pop_last();
    }
    p.ref_tags = p.ref_tags.intersection(&p.tags).copied().collect();
    p.grp = p.grp && p.cap.is_some_and(|v| v > 5);
    p
}

fn build(p: &Plan) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (idx, e) in &p.entries {
        let base = i(*idx);
        created(&mut a, &base);
        if let Some(m) = e.mtu {
            txt(&mut a, &format!("{base}/mtu"), &m.to_string());
        }
        match e.mode {
            1 => txt(&mut a, &format!("{base}/a1"), "x"),
            2 => txt(&mut a, &format!("{base}/b1"), "y"),
            _ => {}
        }
        if let Some(s) = e.serial {
            txt(&mut a, &format!("{base}/serial"), &format!("s{s}"));
        }
        if let Some(s) = e.site {
            txt(&mut a, &format!("{base}/site"), &format!("p{s}"));
        }
        if let Some(r) = e.reference {
            txt(&mut a, &format!("{base}/ref"), &name(r));
        }
        if let Some(l) = e.limit {
            txt(&mut a, &format!("{base}/limite"), &l.to_string());
        }
        if let Some(d) = e.throughput {
            txt(&mut a, &format!("{base}/debit"), &d.to_string());
        }
        if e.opt & 1 != 0 {
            txt(&mut a, &format!("{base}/opt/x"), "v");
        }
        if e.opt & 2 != 0 {
            txt(&mut a, &format!("{base}/opt/y"), "v");
        }
        if e.tcp {
            txt(&mut a, &format!("{base}/tcp1"), "80");
        }
        if e.udp {
            txt(&mut a, &format!("{base}/udp1"), "53");
        }
    }
    for v in &p.vlans {
        created(&mut a, &format!("/ex-vc:conf/vlan[id='{v}']"));
    }
    for t in &p.tags {
        created(&mut a, &format!("/ex-vc:conf/tag[.='t{t}']"));
    }
    for t in &p.ref_tags {
        created(&mut a, &format!("/ex-vc:conf/ref-tag[.='t{t}']"));
    }
    if let Some(v) = p.cap {
        txt(&mut a, "/ex-vc:conf/plafond", &v.to_string());
    }
    if p.grp {
        txt(&mut a, "/ex-vc:conf/grp/g", "v");
    }
    a
}

// Modifications --------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Op {
    Mtu(u8, u16),
    Cap(Option<u16>),
    Limit(u8, Option<u16>),
    RemoveEntry(u8),
    CreateEntry(u8),
    Reference(u8, Option<u8>),
    Serial(u8, Option<u8>),
    Site(u8, Option<u8>),
    Mode(u8, u8),
    Throughput(u8, Option<u32>),
    OptX(u8, bool),
    AddTag(u8),
    DeleteTag(u8),
    AddRefTag(u8),
    DeleteRefTag(u8),
    AddVlan(u8),
    DeleteVlan(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..5, 100u16..2000).prop_map(|(n, m)| Op::Mtu(n, m)),
        prop::option::of(0u16..200).prop_map(Op::Cap),
        (0u8..5, prop::option::of(0u16..200)).prop_map(|(n, l)| Op::Limit(n, l)),
        (0u8..5).prop_map(Op::RemoveEntry),
        (0u8..7).prop_map(Op::CreateEntry),
        (0u8..5, prop::option::of(0u8..7)).prop_map(|(n, r)| Op::Reference(n, r)),
        (0u8..5, prop::option::of(0u8..2)).prop_map(|(n, s)| Op::Serial(n, s)),
        (0u8..5, prop::option::of(0u8..2)).prop_map(|(n, s)| Op::Site(n, s)),
        (0u8..5, 1u8..3).prop_map(|(n, m)| Op::Mode(n, m)),
        (0u8..5, prop::option::of(1u32..1000)).prop_map(|(n, d)| Op::Throughput(n, d)),
        (0u8..5, any::<bool>()).prop_map(|(n, b)| Op::OptX(n, b)),
        (0u8..4).prop_map(Op::AddTag),
        (0u8..4).prop_map(Op::DeleteTag),
        (0u8..5).prop_map(Op::AddRefTag),
        (0u8..5).prop_map(Op::DeleteRefTag),
        (1u8..8).prop_map(Op::AddVlan),
        (1u8..8).prop_map(Op::DeleteVlan),
    ]
}

/// Écrit ou retire une feuille (retrait d'une feuille absente : sans effet).
fn leaf(a: &mut DataTree, path: &str, value: Option<String>) {
    match value {
        Some(v) => txt(a, path, &v),
        None => removes(a, path),
    }
}

fn apply_op(a: &mut DataTree, o: &Op) {
    match o {
        Op::Mtu(n, m) => txt(a, &format!("{}/mtu", i(*n)), &m.to_string()),
        Op::Cap(p) => leaf(a, "/ex-vc:conf/plafond", p.map(|v| v.to_string())),
        Op::Limit(n, l) => leaf(a, &format!("{}/limite", i(*n)), l.map(|v| v.to_string())),
        Op::RemoveEntry(n) => removes(a, &i(*n)),
        Op::CreateEntry(n) => created(a, &i(*n)),
        Op::Reference(n, r) => leaf(a, &format!("{}/ref", i(*n)), r.map(name)),
        Op::Serial(n, s) => leaf(a, &format!("{}/serial", i(*n)), s.map(|v| format!("s{v}"))),
        Op::Site(n, s) => leaf(a, &format!("{}/site", i(*n)), s.map(|v| format!("p{v}"))),
        Op::Mode(n, 1) => txt(a, &format!("{}/a1", i(*n)), "x"),
        Op::Mode(n, _) => txt(a, &format!("{}/b1", i(*n)), "y"),
        Op::Throughput(n, d) => leaf(a, &format!("{}/debit", i(*n)), d.map(|v| v.to_string())),
        Op::OptX(n, true) => txt(a, &format!("{}/opt/x", i(*n)), "v"),
        Op::OptX(n, false) => removes(a, &format!("{}/opt/x", i(*n))),
        Op::AddTag(t) => created(a, &format!("/ex-vc:conf/tag[.='t{t}']")),
        Op::DeleteTag(t) => removes(a, &format!("/ex-vc:conf/tag[.='t{t}']")),
        Op::AddRefTag(t) => created(a, &format!("/ex-vc:conf/ref-tag[.='t{t}']")),
        Op::DeleteRefTag(t) => removes(a, &format!("/ex-vc:conf/ref-tag[.='t{t}']")),
        Op::AddVlan(v) => created(a, &format!("/ex-vc:conf/vlan[id='{v}']")),
        Op::DeleteVlan(v) => removes(a, &format!("/ex-vc:conf/vlan[id='{v}']")),
    }
}

fn apply_ops(a: &DataTree, ops: &[Op]) -> DataTree {
    let mut b = a.clone();
    for o in ops {
        apply_op(&mut b, o);
    }
    b
}

fn options() -> OptionsValidationComplete {
    OptionsValidationComplete::default()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: RFC7950-8.3.3-MUST-2, BRIEF-TEST-2
    #[test]
    fn prop_partielle_egale_complete(
        plan in plan_arbitrary(),
        ops in prop::collection::vec(op(), 1..5),
    ) {
        let a = build(&repair(plan));
        prop_assume!(validate_complete(&a, &options()).is_ok());
        let b = apply_ops(&a, &ops);
        let d = succeeded(diff(&a, &b), "diff");
        let partial_value = validate_modifications(&b, &d, &options());
        let complete = validate_complete(&b, &options());
        prop_assert_eq!(partial_value, complete, "ops : {:?}", ops);
    }

    // exigence: RFC7950-8.1-MUST-14, BRIEF-TEST-2
    #[test]
    fn prop_validation_deterministe(
        plan in plan_arbitrary(),
        ops in prop::collection::vec(op(), 0..4),
    ) {
        let a = build(&plan);
        prop_assert_eq!(validate_complete(&a, &options()), validate_complete(&a, &options()));

        let b = apply_ops(&a, &ops);
        let d = succeeded(diff(&a, &b), "diff");
        let first_one = validate_modifications(&b, &d, &options());
        let second = validate_modifications(&b, &d, &options());
        prop_assert_eq!(first_one, second);
    }

    // exigence: RFC7950-8.1-MUST-14, BRIEF-TEST-2
    #[test]
    fn prop_violations_triees_sans_doublon(plan in plan_arbitrary()) {
        let a = build(&plan);
        if let Err(r) = validate_complete(&a, &options()) {
            prop_assert!(!r.errors.is_empty(), "rapport vide en Err");
            prop_assert!(
                r.errors.windows(2).all(|w| w[0] < w[1]),
                "rapport non trié ou avec doublon : {:?}",
                r
            );
        }
    }

    // exigence: RFC7950-8.3.3-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_suppressions_idempotentes_et_stables(plan in plan_arbitrary()) {
        let mut a = build(&plan);
        let prior = a.clone();
        let first_one = apply_deletions(&mut a, &options());
        match first_one {
            Ok(removed_entries) => {
                for c in &removed_entries {
                    prop_assert!(prior.obtain(c).is_some(), "retiré mais absent avant : {}", c);
                    prop_assert!(a.obtain(c).is_none(), "rendu mais encore présent : {}", c);
                }
                prop_assert!(
                    removed_entries.windows(2).all(|w| w[0] < w[1]),
                    "chemins non triés ou en double : {:?}",
                    removed_entries
                );
                let after = a.clone();
                let second = apply_deletions(&mut a, &options());
                prop_assert_eq!(second, Ok(Vec::new()));
                prop_assert!(a == after, "second appel : arbre modifié");
            }
            Err(_) => prop_assert!(a == prior, "erreur : l'arbre doit rester inchangé"),
        }
    }

    // exigence: RFC7950-8.1-MUST-10, BRIEF-TEST-2
    #[test]
    fn prop_arbre_valide_apres_suppressions(plan in plan_arbitrary()) {
        let mut a = build(&plan);
        let removed_entries = apply_deletions(&mut a, &options());
        prop_assert!(removed_entries.is_ok(), "le modèle n'a pas de cycle : {:?}", removed_entries);
        if let Err(r) = validate_complete(&a, &options()) {
            prop_assert!(
                r.errors.iter().all(|e| !matches!(e.kind, ValidationKind::WhenFalse { .. })),
                "un nœud reste sous un `when` faux : {:?}",
                r
            );
        }
        // Aucun `choice` n'a deux cas présents.
        for n in 0u8..7 {
            let a1 = a.obtain(&cur_path(&format!("{}/a1", i(n)))).is_some();
            let b1 = a.obtain(&cur_path(&format!("{}/b1", i(n)))).is_some();
            prop_assert!(!(a1 && b1), "deux cas du choix `mode` dans {}", i(n));
            let tcp = a.obtain(&cur_path(&format!("{}/tcp1", i(n)))).is_some();
            let udp = a.obtain(&cur_path(&format!("{}/udp1", i(n)))).is_some();
            prop_assert!(!(tcp && udp), "deux cas du choix `transport` dans {}", i(n));
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_arbres_quelconques(plan in plan_arbitrary()) {
        let a = build(&plan);
        let r = validate_complete(&a, &options());
        prop_assert!(r.is_ok() || r.as_ref().is_err_and(|e| !e.errors.is_empty()));
    }
}
