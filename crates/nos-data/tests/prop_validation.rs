//! Tests de propriétés (WP115T) : validation minimale et valeurs par défaut de `nos_data` (L17, L18,
//! T21, T22, T23). Les modules YANG sont inventés pour ces tests.
//!
//! Écart à la spec, tranché en faveur du contrat : le `path` d'une erreur « obligatoire manquant »
//! est celui du nœud sous lequel la feuille devrait se trouver (son parent), voir `validation.rs`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::defaults::{full_form, reduced_form};
use nos_data::errors::ValidationKind;
use nos_data::value::DataValue;
use nos_data::validation::{OptionsValidation, validate};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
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

const T_VALID: &str = r#"
module t-valid {
  yang-version 1.1; namespace "urn:nos:test:valid"; prefix tv;
  container systeme { leaf contact { type string; mandatory true; } leaf fuseau { type string; default "UTC"; } }
  container services { presence "services actifs";
    choice transport { mandatory true;
      case tcp { leaf port-tcp { type uint16; } }
      case udp { leaf port-udp { type uint16; } } } }
  container options {
    choice mode {
      case a { leaf a1 { type string; mandatory true; } leaf a2 { type string; } }
      case b { leaf b1 { type string; } } } }
}
"#;

const T_DEFAULTS: &str = r#"
module t-defauts {
  yang-version 1.1; namespace "urn:nos:test:defauts"; prefix tdf;
  typedef vitesse { type enumeration { enum lent; enum rapide; } default lent; }
  container reglages {
    choice style { default simple;
      case simple { leaf niveau { type uint8; default 1; } }
      case avance { leaf profondeur { type uint8; default 5; } leaf trace { type boolean; } } }
    container journal { presence "journal actif"; leaf taille { type uint32; default 1024; } }
    leaf allure { type vitesse; }
    leaf allure-imposee { type vitesse; mandatory true; }
  }
}
"#;

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn build(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = succeeded(
            b.add_module_text(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
}

fn ctx_v() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[T_DATA, T_VALID])))
}

fn ctx_data() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| build(&[T_DATA, T_DEFAULTS])))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn i(name: &str) -> String {
    format!("/t-donnees:racine/interface[nom='{name}']")
}

fn rule(seq: u32) -> String {
    format!("/t-donnees:racine/regle[seq='{seq}']")
}

fn txt(a: &mut DataTree, path: &str, text: &str) {
    succeeded(a.define_text(&cur_path(path), text), path);
}

fn created(a: &mut DataTree, path: &str) {
    succeeded(a.create(&cur_path(path)), path);
}

fn word() -> BoxedStrategy<String> {
    "[a-z]{1,6}".boxed()
}

// Générateur de arbres valides dans V ---------------------------------------------------------------

#[derive(Debug, Clone)]
enum OptV {
    /// Cas `a` : `a1` toujours présent, `a2` facultatif.
    A(String, Option<String>),
    /// Cas `b`.
    B(String),
}

#[derive(Debug, Clone)]
struct IfV {
    mtu: Option<u16>,
    /// `watch` présent avec son `threshold` et une `period` facultative.
    watch: Option<(u8, Option<u16>)>,
}

#[derive(Debug, Clone)]
struct PlanV {
    contact: String,
    timezone: Option<String>,
    interfaces: BTreeMap<String, IfV>,
    rules: BTreeMap<u32, Option<String>>,
    /// `services` présent avec un cas `tcp` (`true`) ou `udp` (`false`).
    services: Option<(bool, u16)>,
    options: Option<OptV>,
}

fn plan_v() -> impl Strategy<Value = PlanV> {
    let opt = prop_oneof![
        (word(), prop::option::of(word())).prop_map(|(a1, a2)| OptV::A(a1, a2)),
        word().prop_map(OptV::B),
    ];
    let interface = (
        prop::option::of(68u16..=9216),
        prop::option::of((any::<u8>(), prop::option::of(any::<u16>()))),
    )
        .prop_map(|(mtu, watch)| IfV { mtu, watch });
    (
        word(),
        prop::option::of(word()),
        prop::collection::btree_map("[a-z]{1,4}", interface, 0..6),
        prop::collection::btree_map(1u32..1000, prop::option::of(word()), 0..6),
        prop::option::of((any::<bool>(), any::<u16>())),
        prop::option::of(opt),
    )
        .prop_map(
            |(contact, timezone, interfaces, rules, services, options)| PlanV {
                contact,
                timezone,
                interfaces,
                rules,
                services,
                options,
            },
        )
}

fn build_v(p: &PlanV) -> DataTree {
    let mut a = DataTree::new(ctx_v());
    txt(&mut a, "/t-valid:systeme/contact", &p.contact);
    if let Some(f) = &p.timezone {
        txt(&mut a, "/t-valid:systeme/fuseau", f);
    }
    for (name, itf) in &p.interfaces {
        created(&mut a, &i(name));
        if let Some(m) = itf.mtu {
            txt(&mut a, &format!("{}/mtu", i(name)), &m.to_string());
        }
        if let Some((threshold, period)) = itf.watch {
            txt(
                &mut a,
                &format!("{}/surveillance/seuil", i(name)),
                &threshold.to_string(),
            );
            if let Some(per) = period {
                txt(
                    &mut a,
                    &format!("{}/surveillance/periode", i(name)),
                    &per.to_string(),
                );
            }
        }
    }
    for (seq, comment) in &p.rules {
        txt(&mut a, &format!("{}/action", rule(*seq)), "accepter");
        if let Some(c) = comment {
            txt(&mut a, &format!("{}/commentaire", rule(*seq)), c);
        }
    }
    if let Some((tcp, port)) = p.services {
        let leaf = if tcp { "port-tcp" } else { "port-udp" };
        txt(
            &mut a,
            &format!("/t-valid:services/{leaf}"),
            &port.to_string(),
        );
    }
    match &p.options {
        Some(OptV::A(a1, a2)) => {
            txt(&mut a, "/t-valid:options/a1", a1);
            if let Some(v) = a2 {
                txt(&mut a, "/t-valid:options/a2", v);
            }
        }
        Some(OptV::B(b1)) => txt(&mut a, "/t-valid:options/b1", b1),
        None => {}
    }
    a
}

/// Feuilles obligatoires présentes dont le retrait laisse une erreur : (chemin de la feuille, chemin
/// du parent attendu dans l'erreur, nom de la feuille).
fn mandatory_removable(p: &PlanV) -> Vec<(String, String, &'static str)> {
    let mut v = vec![(
        "/t-valid:systeme/contact".to_owned(),
        "/t-valid:systeme".to_owned(),
        "contact",
    )];
    for seq in p.rules.keys() {
        v.push((format!("{}/action", rule(*seq)), rule(*seq), "action"));
    }
    for (name, itf) in &p.interfaces {
        if itf.watch.is_some() {
            v.push((
                format!("{}/surveillance/seuil", i(name)),
                format!("{}/surveillance", i(name)),
                "seuil",
            ));
        }
    }
    // Retirer `a1` seul ferait disparaître le cas `a` : on ne le retire que si `a2` reste.
    if let Some(OptV::A(_, Some(_))) = &p.options {
        v.push((
            "/t-valid:options/a1".to_owned(),
            "/t-valid:options".to_owned(),
            "a1",
        ));
    }
    v
}

// Générateur d'arbres dans D ---------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Mode {
    Vlan(u16),
    Vlans(Vec<u16>),
}

#[derive(Debug, Clone)]
struct If {
    mtu: Option<u16>,
    state: Option<&'static str>,
    mode: Option<Mode>,
    /// `watch` créé, avec une `period` facultative.
    watch: Option<Option<u16>>,
    description: Option<String>,
}

#[derive(Debug, Clone)]
enum StyleOptionD {
    Level(u8),
    Advance(Option<u8>, Option<bool>),
}

#[derive(Debug, Clone)]
struct RegDelta {
    style: Option<StyleOptionD>,
    /// `log` créé, avec une `size` facultative.
    log: Option<Option<u32>>,
    pace: Option<&'static str>,
    imposed: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct PlanDelta {
    active: Option<bool>,
    servers: Vec<&'static str>,
    interfaces: BTreeMap<String, If>,
    settings: Option<RegDelta>,
}

fn plan_d() -> impl Strategy<Value = PlanDelta> {
    let mode = prop_oneof![
        prop::sample::select(vec![1u16, 2]).prop_map(Mode::Vlan),
        prop::collection::vec(prop::sample::select(vec![1u16, 2, 3]), 1..3).prop_map(Mode::Vlans),
    ];
    let interface = (
        prop::option::of(prop::sample::select(vec![1500u16, 9000, 1400])),
        prop::option::of(prop::sample::select(vec!["active", "inactive"])),
        prop::option::of(mode),
        prop::option::of(prop::option::of(prop::sample::select(vec![30u16, 60]))),
        prop::option::of(word()),
    )
        .prop_map(|(mtu, state, mode, watch, description)| If {
            mtu,
            state,
            mode,
            watch,
            description,
        });
    let style = prop_oneof![
        prop::sample::select(vec![1u8, 2]).prop_map(StyleOptionD::Level),
        (
            prop::option::of(prop::sample::select(vec![5u8, 6])),
            prop::option::of(any::<bool>())
        )
            .prop_map(|(p, t)| StyleOptionD::Advance(p, t)),
    ];
    let settings = (
        prop::option::of(style),
        prop::option::of(prop::option::of(prop::sample::select(vec![1024u32, 2048]))),
        prop::option::of(prop::sample::select(vec!["lent", "rapide"])),
        prop::option::of(prop::sample::select(vec!["lent", "rapide"])),
    )
        .prop_map(|(style, log, pace, imposed)| RegDelta {
            style,
            log,
            pace,
            imposed,
        });
    (
        prop::option::of(any::<bool>()),
        prop::collection::vec(prop::sample::select(vec!["ntp1", "ntp2", "ntp9"]), 0..4),
        prop::collection::btree_map("[a-z]{1,3}", interface, 0..4),
        prop::option::of(settings),
    )
        .prop_map(|(active, servers, interfaces, settings)| PlanDelta {
            active,
            servers,
            interfaces,
            settings,
        })
}

fn build_data(p: &PlanDelta) -> DataTree {
    let g = "/t-defauts:reglages";
    let r = "/t-donnees:racine";
    let mut a = DataTree::new(ctx_data());
    if let Some(b) = p.active {
        txt(&mut a, &format!("{r}/actif"), &b.to_string());
    }
    for s in &p.servers {
        created(&mut a, &format!("{r}/serveurs[.='{s}']"));
    }
    for (name, itf) in &p.interfaces {
        let base = i(name);
        created(&mut a, &base);
        if let Some(m) = itf.mtu {
            txt(&mut a, &format!("{base}/mtu"), &m.to_string());
        }
        if let Some(e) = itf.state {
            txt(&mut a, &format!("{base}/etat"), e);
        }
        match &itf.mode {
            Some(Mode::Vlan(v)) => txt(&mut a, &format!("{base}/vlan"), &v.to_string()),
            Some(Mode::Vlans(vs)) => {
                for v in vs {
                    created(&mut a, &format!("{base}/vlans[.='{v}']"));
                }
            }
            None => {}
        }
        match itf.watch {
            Some(Some(per)) => txt(
                &mut a,
                &format!("{base}/surveillance/periode"),
                &per.to_string(),
            ),
            Some(None) => created(&mut a, &format!("{base}/surveillance")),
            None => {}
        }
        if let Some(d) = &itf.description {
            txt(&mut a, &format!("{base}/description"), d);
        }
    }
    if let Some(rg) = &p.settings {
        match &rg.style {
            Some(StyleOptionD::Level(n)) => txt(&mut a, &format!("{g}/niveau"), &n.to_string()),
            Some(StyleOptionD::Advance(prof, trace)) => {
                if let Some(pr) = prof {
                    txt(&mut a, &format!("{g}/profondeur"), &pr.to_string());
                }
                if let Some(t) = trace {
                    txt(&mut a, &format!("{g}/trace"), &t.to_string());
                }
            }
            None => {}
        }
        match rg.log {
            Some(Some(t)) => txt(&mut a, &format!("{g}/journal/taille"), &t.to_string()),
            Some(None) => created(&mut a, &format!("{g}/journal")),
            None => {}
        }
        if let Some(al) = rg.pace {
            txt(&mut a, &format!("{g}/allure"), al);
        }
        if let Some(im) = rg.imposed {
            txt(&mut a, &format!("{g}/allure-imposee"), im);
        }
    }
    a
}

/// Contenu avec les marques, dans l'ordre du parcours.
fn content(a: &DataTree) -> Vec<(String, Option<String>, bool)> {
    a.browse()
        .map(|(c, v)| {
            (
                c.to_string(),
                v.value().map(DataValue::canonical_form),
                v.is_default(),
            )
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // L17
    // exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-2, RFC7950-7.6.5-MUST-3, RFC7950-7.9.4-MUST-1
    #[test]
    fn l17_prop_arbres_valides(plan in plan_v()) {
        let a = build_v(&plan);
        let r = validate(&a, &OptionsValidation::default());
        prop_assert!(r.is_ok(), "arbre refusé : {:?}\nplan : {:?}", r, plan);
    }

    // L18
    // exigence: RFC7950-7.6.5-MUST-1, RFC7950-7.6.5-MUST-2, RFC7950-7.6.5-MUST-3
    #[test]
    fn l18_prop_retrait_obligatoire_detecte(plan in plan_v(), choice in any::<usize>()) {
        let mut a = build_v(&plan);
        let candidates = mandatory_removable(&plan);
        let (leaf, parent, name) = &candidates[choice % candidates.len()];
        let removes = a.delete(&cur_path(leaf));
        prop_assert_eq!(removes.as_ref().ok(), Some(&true), "retrait de {}", leaf);

        let r = validate(&a, &OptionsValidation::default());
        match r {
            Ok(()) => prop_assert!(false, "retrait de {} non détecté", leaf),
            Err(report) => {
                prop_assert_eq!(report.errors.len(), 1, "rapport : {:?}", report);
                let e = &report.errors[0];
                prop_assert_eq!(&e.path, &cur_path(parent));
                prop_assert_eq!(
                    &e.kind,
                    &ValidationKind::MissingMandatory { name: (*name).to_owned() }
                );
            }
        }
    }

    // T21
    // exigence: RFC6243-2.2-MUST-1, RFC7950-7.6.1-MUST-2
    #[test]
    fn t21_prop_reduite_idempotente(plan in plan_d()) {
        let a = build_data(&plan);
        let r = reduced_form(&a);
        prop_assert_eq!(content(&reduced_form(&r)), content(&r));
        let c = full_form(&a);
        prop_assert_eq!(content(&full_form(&c)), content(&c));
    }

    // T22
    // exigence: RFC6243-2.2.1-MUST-1, RFC6243-3.1-MUST-1
    #[test]
    fn t22_prop_equivalences(plan in plan_d()) {
        let a = build_data(&plan);
        prop_assert!(reduced_form(&full_form(&a)) == reduced_form(&a));
        prop_assert!(full_form(&reduced_form(&a)) == full_form(&a));
    }

    // T23
    // exigence: RFC7950-7.6.1-MUST-4, RFC7950-7.7.2-MUST-1
    #[test]
    fn t23_prop_complete_ne_change_que_des_defauts(plan in plan_d()) {
        let a = build_data(&plan);
        let c = full_form(&a);

        // Tout nœud de A est dans la forme complète, avec la même valeur.
        for (path, v) in a.browse() {
            let n = c.obtain(&path);
            prop_assert!(n.is_some(), "nœud perdu : {}", path);
            prop_assert_eq!(
                n.and_then(|x| x.value().cloned()),
                v.value().cloned(),
                "valeur changée : {}", path
            );
        }

        // Tout nœud ajouté est un défaut marqué et effectif, ou un conteneur nécessaire à un défaut.
        for (path, v) in c.browse() {
            if a.obtain(&path).is_some() {
                continue;
            }
            match v.value() {
                Some(val) => {
                    prop_assert!(v.is_default(), "ajout non marqué : {}", path);
                    prop_assert!(
                        v.schema().defaults().contains(&val.canonical_form()),
                        "{} n'est pas un défaut de son nœud", path
                    );
                }
                None => {
                    prop_assert!(
                        matches!(v.schema().kind(), NodeKind::Container { .. }),
                        "ajout inattendu : {}", path
                    );
                }
            }
        }
    }
}
