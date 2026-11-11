//! Tests de propriétés (WP211T) : validation complète de `nos_data::validation` (contrat WP201) :
//! égalité entre validation partielle et complète (V6), déterminisme, tri sans doublon, suppressions
//! automatiques. Le modèle `ex-vc` est le même que dans `validation_complete.rs`.
//!
//! Les arbres valides sont construits **par construction** (un plan « réparé » : `mtu` au moins 576,
//! `serial` distincts, `leafref` vers des cibles existantes, `when` vrais...) ; la propriété garde
//! aussi `prop_assume!(valider_complet(..).is_ok())` pour ne jamais tester la précondition à faux.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_data::erreurs::GenreValidation;
use nos_data::validation::{
    OptionsValidationComplete, appliquer_suppressions, valider_complet, valider_modifications,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const EX_VC: &str = r#"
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

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(EX_VC, FormatSource::Yang),
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&ch(chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&ch(chemin)), chemin);
}

fn retire(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.supprimer(&ch(chemin)), chemin);
}

fn nom(n: u8) -> String {
    format!("e{n}")
}

fn i(n: u8) -> String {
    format!("/ex-vc:conf/interface[name='{}']", nom(n))
}

// Plan d'un arbre ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Entree {
    mtu: Option<u16>,
    /// 0 : aucun cas ; 1 : `a1` ; 2 : `b1`.
    mode: u8,
    serial: Option<u8>,
    site: Option<u8>,
    reference: Option<u8>,
    limite: Option<u16>,
    debit: Option<u32>,
    /// 0 : `opt` absent ; 1 : `opt/x` ; 2 : `opt/y` ; 3 : les deux.
    opt: u8,
    tcp: bool,
    udp: bool,
}

#[derive(Debug, Clone)]
struct Plan {
    entrees: BTreeMap<u8, Entree>,
    vlans: BTreeSet<u8>,
    tags: BTreeSet<u8>,
    ref_tags: BTreeSet<u8>,
    plafond: Option<u16>,
    grp: bool,
}

fn entree() -> impl Strategy<Value = Entree> {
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
            |(mtu, mode, serial, site, reference, limite, debit, opt, tcp, udp)| Entree {
                mtu,
                mode,
                serial,
                site,
                reference,
                limite,
                debit,
                opt,
                tcp,
                udp,
            },
        )
}

/// Plan quelconque : toutes les violations du modèle sont possibles.
fn plan_quelconque() -> impl Strategy<Value = Plan> {
    (
        prop::collection::btree_map(0u8..5, entree(), 0..5),
        prop::collection::btree_set(1u8..8, 0..6),
        prop::collection::btree_set(0u8..4, 0..4),
        prop::collection::btree_set(0u8..5, 0..4),
        prop::option::of(0u16..200),
        any::<bool>(),
    )
        .prop_map(|(entrees, vlans, tags, ref_tags, plafond, grp)| Plan {
            entrees,
            vlans,
            tags,
            ref_tags,
            plafond,
            grp,
        })
}

/// Répare un plan pour qu'il soit valide : chaque règle du modèle est satisfaite par construction.
fn reparer(mut p: Plan) -> Plan {
    let noms: BTreeSet<u8> = p.entrees.keys().copied().collect();
    for (idx, e) in p.entrees.iter_mut() {
        e.mtu = e.mtu.map(|m| 576 + m % 1400);
        if e.mode == 0 {
            e.mode = 1;
        }
        // `serial` distinct par entrée : `unique` est satisfait.
        e.serial = e.serial.map(|_| *idx);
        e.reference = e.reference.filter(|r| noms.contains(r));
        e.limite = match (p.plafond, e.limite) {
            (Some(pl), Some(l)) => Some(l % (pl.max(1))),
            (_, l) => l,
        };
        let when_vrai = e.mtu.is_some_and(|m| m > 1000);
        if !when_vrai {
            e.debit = None;
            e.tcp = false;
        }
        if e.debit.is_none() {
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
    p.grp = p.grp && p.plafond.is_some_and(|v| v > 5);
    p
}

fn construire(p: &Plan) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (idx, e) in &p.entrees {
        let base = i(*idx);
        cree(&mut a, &base);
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
            txt(&mut a, &format!("{base}/ref"), &nom(r));
        }
        if let Some(l) = e.limite {
            txt(&mut a, &format!("{base}/limite"), &l.to_string());
        }
        if let Some(d) = e.debit {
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
        cree(&mut a, &format!("/ex-vc:conf/vlan[id='{v}']"));
    }
    for t in &p.tags {
        cree(&mut a, &format!("/ex-vc:conf/tag[.='t{t}']"));
    }
    for t in &p.ref_tags {
        cree(&mut a, &format!("/ex-vc:conf/ref-tag[.='t{t}']"));
    }
    if let Some(v) = p.plafond {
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
    Plafond(Option<u16>),
    Limite(u8, Option<u16>),
    SupprimerEntree(u8),
    CreerEntree(u8),
    Reference(u8, Option<u8>),
    Serial(u8, Option<u8>),
    Site(u8, Option<u8>),
    Mode(u8, u8),
    Debit(u8, Option<u32>),
    OptX(u8, bool),
    AjouterTag(u8),
    SupprimerTag(u8),
    AjouterRefTag(u8),
    SupprimerRefTag(u8),
    AjouterVlan(u8),
    SupprimerVlan(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..5, 100u16..2000).prop_map(|(n, m)| Op::Mtu(n, m)),
        prop::option::of(0u16..200).prop_map(Op::Plafond),
        (0u8..5, prop::option::of(0u16..200)).prop_map(|(n, l)| Op::Limite(n, l)),
        (0u8..5).prop_map(Op::SupprimerEntree),
        (0u8..7).prop_map(Op::CreerEntree),
        (0u8..5, prop::option::of(0u8..7)).prop_map(|(n, r)| Op::Reference(n, r)),
        (0u8..5, prop::option::of(0u8..2)).prop_map(|(n, s)| Op::Serial(n, s)),
        (0u8..5, prop::option::of(0u8..2)).prop_map(|(n, s)| Op::Site(n, s)),
        (0u8..5, 1u8..3).prop_map(|(n, m)| Op::Mode(n, m)),
        (0u8..5, prop::option::of(1u32..1000)).prop_map(|(n, d)| Op::Debit(n, d)),
        (0u8..5, any::<bool>()).prop_map(|(n, b)| Op::OptX(n, b)),
        (0u8..4).prop_map(Op::AjouterTag),
        (0u8..4).prop_map(Op::SupprimerTag),
        (0u8..5).prop_map(Op::AjouterRefTag),
        (0u8..5).prop_map(Op::SupprimerRefTag),
        (1u8..8).prop_map(Op::AjouterVlan),
        (1u8..8).prop_map(Op::SupprimerVlan),
    ]
}

/// Écrit ou retire une feuille (retrait d'une feuille absente : sans effet).
fn feuille(a: &mut ArbreDonnees, chemin: &str, valeur: Option<String>) {
    match valeur {
        Some(v) => txt(a, chemin, &v),
        None => retire(a, chemin),
    }
}

fn appliquer_op(a: &mut ArbreDonnees, o: &Op) {
    match o {
        Op::Mtu(n, m) => txt(a, &format!("{}/mtu", i(*n)), &m.to_string()),
        Op::Plafond(p) => feuille(a, "/ex-vc:conf/plafond", p.map(|v| v.to_string())),
        Op::Limite(n, l) => feuille(a, &format!("{}/limite", i(*n)), l.map(|v| v.to_string())),
        Op::SupprimerEntree(n) => retire(a, &i(*n)),
        Op::CreerEntree(n) => cree(a, &i(*n)),
        Op::Reference(n, r) => feuille(a, &format!("{}/ref", i(*n)), r.map(nom)),
        Op::Serial(n, s) => feuille(a, &format!("{}/serial", i(*n)), s.map(|v| format!("s{v}"))),
        Op::Site(n, s) => feuille(a, &format!("{}/site", i(*n)), s.map(|v| format!("p{v}"))),
        Op::Mode(n, 1) => txt(a, &format!("{}/a1", i(*n)), "x"),
        Op::Mode(n, _) => txt(a, &format!("{}/b1", i(*n)), "y"),
        Op::Debit(n, d) => feuille(a, &format!("{}/debit", i(*n)), d.map(|v| v.to_string())),
        Op::OptX(n, true) => txt(a, &format!("{}/opt/x", i(*n)), "v"),
        Op::OptX(n, false) => retire(a, &format!("{}/opt/x", i(*n))),
        Op::AjouterTag(t) => cree(a, &format!("/ex-vc:conf/tag[.='t{t}']")),
        Op::SupprimerTag(t) => retire(a, &format!("/ex-vc:conf/tag[.='t{t}']")),
        Op::AjouterRefTag(t) => cree(a, &format!("/ex-vc:conf/ref-tag[.='t{t}']")),
        Op::SupprimerRefTag(t) => retire(a, &format!("/ex-vc:conf/ref-tag[.='t{t}']")),
        Op::AjouterVlan(v) => cree(a, &format!("/ex-vc:conf/vlan[id='{v}']")),
        Op::SupprimerVlan(v) => retire(a, &format!("/ex-vc:conf/vlan[id='{v}']")),
    }
}

fn appliquer_ops(a: &ArbreDonnees, ops: &[Op]) -> ArbreDonnees {
    let mut b = a.clone();
    for o in ops {
        appliquer_op(&mut b, o);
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
        plan in plan_quelconque(),
        ops in prop::collection::vec(op(), 1..5),
    ) {
        let a = construire(&reparer(plan));
        prop_assume!(valider_complet(&a, &options()).is_ok());
        let b = appliquer_ops(&a, &ops);
        let d = reussi(diff(&a, &b), "diff");
        let partielle = valider_modifications(&b, &d, &options());
        let complete = valider_complet(&b, &options());
        prop_assert_eq!(partielle, complete, "ops : {:?}", ops);
    }

    // exigence: RFC7950-8.1-MUST-14, BRIEF-TEST-2
    #[test]
    fn prop_validation_deterministe(
        plan in plan_quelconque(),
        ops in prop::collection::vec(op(), 0..4),
    ) {
        let a = construire(&plan);
        prop_assert_eq!(valider_complet(&a, &options()), valider_complet(&a, &options()));

        let b = appliquer_ops(&a, &ops);
        let d = reussi(diff(&a, &b), "diff");
        let premiere = valider_modifications(&b, &d, &options());
        let seconde = valider_modifications(&b, &d, &options());
        prop_assert_eq!(premiere, seconde);
    }

    // exigence: RFC7950-8.1-MUST-14, BRIEF-TEST-2
    #[test]
    fn prop_violations_triees_sans_doublon(plan in plan_quelconque()) {
        let a = construire(&plan);
        if let Err(r) = valider_complet(&a, &options()) {
            prop_assert!(!r.erreurs.is_empty(), "rapport vide en Err");
            prop_assert!(
                r.erreurs.windows(2).all(|w| w[0] < w[1]),
                "rapport non trié ou avec doublon : {:?}",
                r
            );
        }
    }

    // exigence: RFC7950-8.3.3-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_suppressions_idempotentes_et_stables(plan in plan_quelconque()) {
        let mut a = construire(&plan);
        let avant = a.clone();
        let premiere = appliquer_suppressions(&mut a, &options());
        match premiere {
            Ok(retires) => {
                for c in &retires {
                    prop_assert!(avant.obtenir(c).is_some(), "retiré mais absent avant : {}", c);
                    prop_assert!(a.obtenir(c).is_none(), "rendu mais encore présent : {}", c);
                }
                prop_assert!(
                    retires.windows(2).all(|w| w[0] < w[1]),
                    "chemins non triés ou en double : {:?}",
                    retires
                );
                let apres = a.clone();
                let seconde = appliquer_suppressions(&mut a, &options());
                prop_assert_eq!(seconde, Ok(Vec::new()));
                prop_assert!(a == apres, "second appel : arbre modifié");
            }
            Err(_) => prop_assert!(a == avant, "erreur : l'arbre doit rester inchangé"),
        }
    }

    // exigence: RFC7950-8.1-MUST-10, BRIEF-TEST-2
    #[test]
    fn prop_arbre_valide_apres_suppressions(plan in plan_quelconque()) {
        let mut a = construire(&plan);
        let retires = appliquer_suppressions(&mut a, &options());
        prop_assert!(retires.is_ok(), "le modèle n'a pas de cycle : {:?}", retires);
        if let Err(r) = valider_complet(&a, &options()) {
            prop_assert!(
                r.erreurs.iter().all(|e| !matches!(e.genre, GenreValidation::WhenFaux { .. })),
                "un nœud reste sous un `when` faux : {:?}",
                r
            );
        }
        // Aucun `choice` n'a deux cas présents.
        for n in 0u8..7 {
            let a1 = a.obtenir(&ch(&format!("{}/a1", i(n)))).is_some();
            let b1 = a.obtenir(&ch(&format!("{}/b1", i(n)))).is_some();
            prop_assert!(!(a1 && b1), "deux cas du choix `mode` dans {}", i(n));
            let tcp = a.obtenir(&ch(&format!("{}/tcp1", i(n)))).is_some();
            let udp = a.obtenir(&ch(&format!("{}/udp1", i(n)))).is_some();
            prop_assert!(!(tcp && udp), "deux cas du choix `transport` dans {}", i(n));
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_aucune_panique_arbres_quelconques(plan in plan_quelconque()) {
        let a = construire(&plan);
        let r = valider_complet(&a, &options());
        prop_assert!(r.is_ok() || r.as_ref().is_err_and(|e| !e.erreurs.is_empty()));
    }
}
