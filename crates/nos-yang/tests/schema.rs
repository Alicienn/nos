//! Tests d'acceptation verrouillés (WP110T) : interrogation du schéma et des types.
//!
//! Contexte commun : `example-network`, `example-augment` et `example-option` (avec `encryption`), compilés
//! depuis les modules inventés de `tests/fixtures/context/`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use nos_yang::context::{ContextBuilder, YangContext, Identity};
use nos_yang::errors::YangError;
use nos_yang::schema::{Bound, NodeKind, TypeKind, Pattern, NodeSchema, Range, CanonicalValue};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte")
}

fn build() -> YangContext {
    let r = ContextBuilder::new()
        .search_path(&fixtures())
        .load_module("ex-reseau", None)
        .and_then(|c| c.load_module("ex-augment", None))
        .and_then(|c| c.load_module("ex-option", None))
        .map(|c| c.activate_features("ex-option", &["chiffrement"]))
        .and_then(|c| c.compile());
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation du contexte commun impossible : {e}"),
    }
}

fn ctx() -> &'static YangContext {
    static CTX: OnceLock<YangContext> = OnceLock::new();
    CTX.get_or_init(build)
}

fn n(path: &str) -> NodeSchema<'static> {
    match ctx().node(path) {
        Ok(x) => x,
        Err(e) => panic!("nœud {path} introuvable : {e}"),
    }
}

fn iface(name: &str) -> NodeSchema<'static> {
    n(&format!("/ex-reseau:reseau/interface/{name}"))
}

fn res(name: &str) -> NodeSchema<'static> {
    n(&format!("/ex-reseau:reseau/{name}"))
}

fn named_child<'c>(parent: NodeSchema<'c>, name: &str) -> NodeSchema<'c> {
    match parent.children().into_iter().find(|e| e.name() == name) {
        Some(e) => e,
        None => panic!("enfant {name} absent de {}", parent.name()),
    }
}

fn names(v: &[NodeSchema<'_>]) -> Vec<String> {
    v.iter().map(|x| x.name().to_owned()).collect()
}

fn type_of(x: NodeSchema<'static>) -> nos_yang::schema::LeafType<'static> {
    match x.leaf_type() {
        Some(t) => t,
        None => panic!("{} n'a pas de type", x.name()),
    }
}

fn canonical(x: NodeSchema<'static>, text: &str) -> CanonicalValue {
    match x.canonize(text) {
        Ok(v) => v,
        Err(e) => panic!("« {text} » refusé pour {} : {e}", x.name()),
    }
}

fn accepted(x: NodeSchema<'static>, text: &str, expected: &str) {
    assert_eq!(
        canonical(x, text).text,
        expected,
        "valeur {text:?} pour {}",
        x.name()
    );
}

fn refused(x: NodeSchema<'static>, text: &str) {
    match x.canonize(text) {
        Err(YangError::InvalidValue {
            path,
            value,
            reason,
        }) => {
            assert_eq!(path, x.schema_path());
            assert_eq!(value, text);
            assert!(!reason.is_empty());
        }
        other => panic!(
            "ValeurInvalide attendue pour {text:?} sur {}, reçu {other:?}",
            x.name()
        ),
    }
}

fn browse(x: NodeSchema<'static>, v: &mut Vec<NodeSchema<'static>>) {
    v.push(x);
    for e in x.children() {
        browse(e, v);
    }
}

fn all() -> Vec<NodeSchema<'static>> {
    let mut v = Vec::new();
    for r in ctx().roots() {
        browse(r, &mut v);
    }
    browse(n("/ex-reseau:redemarrer"), &mut v);
    browse(n("/ex-reseau:alerte"), &mut v);
    v
}

// exigence: BRIEF-TEST-3
#[test]
fn s01_node_by_path() {
    let mtu = n("/ex-reseau:reseau/interface/mtu");
    assert_eq!(mtu.name(), "mtu");
    assert_eq!(mtu.module(), "ex-reseau");
    assert_eq!(mtu.namespace(), "urn:exemple:reseau");
    assert_eq!(mtu.kind(), NodeKind::Leaf);
    assert!(mtu.is_config());
    assert_eq!(mtu.schema_path(), "/ex-reseau:reseau/interface/mtu");
    assert_eq!(mtu.parent(), Some(n("/ex-reseau:reseau/interface")));
    assert_eq!(n("/ex-reseau:reseau").parent(), None);
    // Un préfixe redondant est toléré en entrée.
    assert_eq!(
        n("/ex-reseau:reseau/ex-reseau:interface/ex-reseau:mtu"),
        mtu
    );
    assert_eq!(n("/ex-reseau:reseau/interface/mtu"), mtu);
}

// exigence: BRIEF-TEST-3
#[test]
fn s02_invalid_path() {
    for bad in [
        "reseau/interface",
        "/reseau",
        "",
        "/",
        "//",
        "/ex-reseau:reseau/",
        "/ex-reseau:reseau//interface",
        "/ex-reseau:reseau/interface[nom='a']",
        "/ex-reseau:reseau/*",
        "/ex-reseau:reseau/..",
        "/ex-reseau:reseau/.",
        "/ex-reseau:reseau/ interface",
        "/ex-reseau:1reseau",
    ] {
        match ctx().node(bad) {
            Err(YangError::InvalidSchemaPath { path, reason }) => {
                assert_eq!(path, bad);
                assert!(!reason.is_empty());
            }
            other => panic!("CheminSchemaInvalide attendue pour {bad:?}, reçu {other:?}"),
        }
    }
    for absent in [
        "/ex-reseau:reseau/absent",
        "/inconnu:reseau",
        "/ex-reseau:absent",
        "/ex-reseau:reseau/interface/mode/vlan",
        "/ex-reseau:reseau/interface/acces",
    ] {
        assert_eq!(
            ctx().node(absent).unwrap_err(),
            YangError::NodeMissing {
                path: absent.to_owned()
            }
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn s03_prefix_required_after_module_change() {
    let without = "/ex-reseau:reseau/interface/cout";
    assert_eq!(
        ctx().node(without).unwrap_err(),
        YangError::NodeMissing {
            path: without.to_owned()
        }
    );
    let cost = n("/ex-reseau:reseau/interface/ex-augment:cout");
    assert_eq!(cost.module(), "ex-augment");
    assert_eq!(
        cost.schema_path(),
        "/ex-reseau:reseau/interface/ex-augment:cout"
    );
    let interface = n("/ex-reseau:reseau/interface");
    assert_eq!(interface.child(Some("ex-augment"), "cout"), Some(cost));
    assert_eq!(interface.child(None, "cout"), None);
    assert_eq!(interface.child(None, "mtu"), Some(iface("mtu")));
    assert_eq!(
        interface.child(Some("ex-reseau"), "mtu"),
        Some(iface("mtu"))
    );
    assert_eq!(interface.child(Some("ex-augment"), "mtu"), None);
    assert_eq!(interface.child(None, "absent"), None);
    // Les choix ne sont jamais rendus, leurs enfants de données oui.
    assert_eq!(interface.child(None, "mode"), None);
    assert_eq!(interface.child(None, "vlan"), Some(iface("vlan")));
}

// exigence: BRIEF-TEST-3
#[test]
fn s04_kinds() {
    use NodeKind::*;
    assert_eq!(
        n("/ex-reseau:reseau").kind(),
        Container { presence: false }
    );
    assert_eq!(res("surveillance").kind(), Container { presence: true });
    assert_eq!(res("interface").kind(), List);
    assert_eq!(res("groupes").kind(), LeavesList);
    let mode = named_child(res("interface"), "mode");
    assert_eq!(mode.kind(), Choice);
    assert_eq!(named_child(mode, "acces").kind(), Case);
    assert_eq!(named_child(mode, "tronc").kind(), Case);
    assert_eq!(n("/ex-reseau:redemarrer").kind(), Rpc);
    assert_eq!(n("/ex-reseau:redemarrer/input").kind(), Entry);
    assert_eq!(n("/ex-reseau:redemarrer/output").kind(), Output);
    assert_eq!(n("/ex-reseau:redemarrer/input").name(), "input");
    assert_eq!(n("/ex-reseau:alerte").kind(), Notification);
    assert_eq!(iface("reset").kind(), Action);
    assert_eq!(res("extra").kind(), Anydata);
    let media = named_child(n("/ex-reseau:reseau"), "media");
    assert_eq!(media.parent(), Some(n("/ex-reseau:reseau")));
    assert_eq!(iface("nom").kind(), Leaf);
    assert_eq!(iface("vlans").kind(), LeavesList);
    assert_eq!(
        n("/ex-reseau:journal").kind(),
        Container { presence: false }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn s05_config_inherited() {
    assert!(!res("etat").is_config());
    assert!(!n("/ex-reseau:reseau/etat/compteur").is_config());
    assert!(n("/ex-reseau:reseau").is_config());
    assert!(res("interface").is_config());
    assert!(iface("nom").is_config());
    let mode = named_child(res("interface"), "mode");
    assert!(mode.is_config());
    assert!(named_child(mode, "acces").is_config());
    for rpc in [
        "/ex-reseau:redemarrer",
        "/ex-reseau:redemarrer/input",
        "/ex-reseau:redemarrer/output",
        "/ex-reseau:alerte",
    ] {
        assert!(!n(rpc).is_config(), "{rpc}");
    }
    assert!(!iface("reset").is_config());
}

// exigence: RFC7950-7.8.2-MUST-1, RFC7950-7.8.2-MUST-3
#[test]
fn s06_keys_in_key_order() {
    let neighbor = res("voisin");
    assert_eq!(names(&neighbor.keys()), ["adresse", "vrf"]);
    // Les feuilles sont définies dans l'ordre inverse.
    let children = names(&neighbor.children());
    assert_eq!(children, ["vrf", "adresse"]);
    assert_eq!(names(&res("interface").keys()), ["nom"]);
    assert_eq!(names(&res("regle").keys()), ["seq"]);
    assert!(n("/ex-reseau:reseau/voisin/adresse").is_key());
    assert!(n("/ex-reseau:reseau/voisin/vrf").is_key());
    assert!(iface("nom").is_key());
    assert!(!iface("mtu").is_key());
    assert!(!res("voisin").is_key());
    assert!(iface("mtu").keys().is_empty());
    assert!(n("/ex-reseau:reseau").keys().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn s07_user_order() {
    assert!(res("regle").ordered_by_user());
    assert!(res("groupes").ordered_by_user());
    assert!(res("serveurs").ordered_by_user());
    assert!(!res("interface").ordered_by_user());
    assert!(!iface("vlans").ordered_by_user());
    assert!(!res("voisin").ordered_by_user());
    assert!(!iface("mtu").ordered_by_user());
    assert!(!n("/ex-reseau:reseau").ordered_by_user());
}

// exigence: BRIEF-TEST-3
#[test]
fn s08_children_schema_order() {
    let interface = n("/ex-reseau:reseau/interface");
    let data = interface.children_data();
    let file: Vec<String> = data
        .iter()
        .filter(|e| e.module() == "ex-reseau")
        .map(|e| e.name().to_owned())
        .collect();
    // Les actions viennent après les nœuds de données du même groupe.
    assert_eq!(
        file,
        [
            "nom",
            "description",
            "etat",
            "mtu",
            "genre",
            "vitesse",
            "drapeaux",
            "boucle-locale",
            "poids",
            "principale",
            "id-local",
            "cle-publique",
            "role",
            "vlan",
            "vlans",
            "reset",
        ]
    );
    // L'enfant ajouté par un autre module vient après ceux du module du parent.
    let names_all = names(&data);
    assert_eq!(names_all.last().map(String::as_str), Some("cout"));
    assert_eq!(names_all.len(), file.len() + 1);
    // Enfants de reseau, dans l'ordre du fichier.
    assert_eq!(
        names(&n("/ex-reseau:reseau").children_data()),
        [
            "interface",
            "groupes",
            "serveurs",
            "surveillance",
            "paires",
            "longueur-onde",
            "regle",
            "voisin",
            "options",
            "repere",
            "actif",
            "decalage",
            "etat",
            "extra",
            "trace",
        ]
    );
    // `trace` vient d'un augment du sous-module (même module) : après les nœuds du texte principal.
    assert_eq!(n("/ex-reseau:reseau/trace").module(), "ex-reseau");
    // Une feuille n'a pas d'enfants ; rpc : input puis output.
    assert!(iface("mtu").children().is_empty());
    assert_eq!(
        names(&n("/ex-reseau:redemarrer").children()),
        ["input", "output"]
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn s09_transparent_choices() {
    let interface = n("/ex-reseau:reseau/interface");
    let data = names(&interface.children_data());
    assert!(data.contains(&"vlan".to_owned()));
    assert!(data.contains(&"vlans".to_owned()));
    for cache in ["mode", "acces", "tronc"] {
        assert!(!data.contains(&cache.to_owned()), "{cache} visible");
    }
    let children = names(&interface.children());
    assert!(children.contains(&"mode".to_owned()));
    assert!(!children.contains(&"vlan".to_owned()));
    let mode = named_child(interface, "mode");
    let access = named_child(mode, "acces");
    assert_eq!(names(&mode.children()), ["acces", "tronc"]);
    let vlan = iface("vlan");
    assert_eq!(vlan.parent_choice(), Some((mode, access)));
    assert_eq!(access.parent_choice(), Some((mode, access)));
    assert_eq!(iface("mtu").parent_choice(), None);
    assert_eq!(vlan.parent(), Some(access));
    assert_eq!(vlan.parent_data(), Some(interface));
    assert_eq!(access.parent(), Some(mode));
    assert_eq!(access.parent_data(), Some(interface));
    assert_eq!(mode.parent(), Some(interface));
    assert_eq!(mode.schema_path(), "/ex-reseau:reseau/interface");
    assert_eq!(access.schema_path(), "/ex-reseau:reseau/interface");
    let trunk = named_child(mode, "tronc");
    assert_eq!(iface("vlans").parent_choice(), Some((mode, trunk)));
}

// exigence: BRIEF-TEST-3
#[test]
fn s10_round_trip_paths() {
    let all = all();
    assert_eq!(all.len(), 59, "nombre de nœuds du parcours complet");
    let paths: BTreeSet<String> = all.iter().map(|x| x.schema_path()).collect();
    for expected in [
        "/ex-reseau:reseau/interface/mtu",
        "/ex-reseau:reseau/interface/ex-augment:cout",
        "/ex-reseau:journal/niveau",
        "/ex-option:securite/cle",
        "/ex-reseau:redemarrer/output/statut",
        "/ex-reseau:alerte/message",
        "/ex-reseau:reseau/etat/compteur",
    ] {
        assert!(paths.contains(expected), "{expected} non atteint");
    }
    // Le rang suit le parcours en profondeur, préfixe, des modules implémentés (modules triés,
    // données puis rpc puis notifications) : il vaut l'indice dans ce parcours.
    for (i, x) in all.iter().enumerate() {
        assert_eq!(x.id().rank() as usize, i, "{}", x.schema_path());
    }
    let mut seen_items = BTreeSet::new();
    for x in &all {
        if matches!(x.kind(), NodeKind::Choice | NodeKind::Case) {
            continue;
        }
        let reread = ctx().node(&x.schema_path());
        assert_eq!(reread.map(|r| r.id()), Ok(x.id()), "{}", x.schema_path());
        assert!(
            seen_items.insert(x.id()),
            "identifiant en double pour {}",
            x.schema_path()
        );
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn s11_credentials() {
    for x in all() {
        assert_eq!(ctx().node_by_id(x.id()), Some(x), "{}", x.schema_path());
    }
    // Même jeu de modules (même empreinte) compilé à part : un identifiant y désigne le même nœud.
    let other = build();
    assert_eq!(other.fingerprint(), ctx().fingerprint());
    for x in all() {
        let reread = other.node_by_id(x.id());
        assert_eq!(
            reread.map(|r| r.schema_path()),
            Some(x.schema_path()),
            "{}",
            x.schema_path()
        );
    }
    // Contexte d'une autre empreinte, plus petit : les identifiants hors de son étendue sont refusés.
    let small = ContextBuilder::new()
        .add_file(&fixtures().join("ex-yin@2024-03-01.yang"))
        .and_then(|c| c.compile());
    let small = match small {
        Ok(c) => c,
        Err(e) => panic!("{e}"),
    };
    assert_ne!(small.fingerprint(), ctx().fingerprint());
    let accepted_items = all()
        .iter()
        .filter(|x| small.node_by_id(x.id()).is_some())
        .count();
    assert!(accepted_items <= 3, "{accepted_items} identifiants étrangers acceptés");
    assert!(accepted_items < all().len());
}

// exigence: RFC7950-9.2.4-MUST-1, RFC7950-9.2.4-MUST-2
#[test]
fn s12_integers() {
    let mtu = type_of(iface("mtu"));
    assert_eq!(mtu.kind(), TypeKind::Uint16);
    assert_eq!(mtu.ranges(), [Range::integers(68, 9216)]);
    assert_eq!(mtu.typedef_name(), None);
    let counter = type_of(n("/ex-reseau:reseau/etat/compteur"));
    assert_eq!(counter.kind(), TypeKind::Uint64);
    assert!(counter.ranges().is_empty());
    assert_eq!(type_of(res("decalage")).kind(), TypeKind::Int8);
    assert!(type_of(res("decalage")).ranges().is_empty());
    assert_eq!(type_of(res("actif")).kind(), TypeKind::Boolean);
    assert_eq!(type_of(iface("vlan")).kind(), TypeKind::Uint16);
    assert!(res("interface").leaf_type().is_none());
}

// exigence: RFC7950-9.3.4-MUST-1
#[test]
fn s13_decimal64() {
    let weight = type_of(iface("poids"));
    assert_eq!(weight.kind(), TypeKind::Decimal64 { digits: 2 });
    assert_eq!(
        weight.ranges(),
        [Range {
            min: Bound::Decimal {
                mantissa: 0,
                digits: 2
            },
            max: Bound::Decimal {
                mantissa: 1_000_000,
                digits: 2
            },
        }]
    );
    assert_eq!(weight.typedef_name().as_deref(), Some("ex-types:debit"));
}

// exigence: RFC7950-9.4.4-MUST-2, RFC7950-9.4.4-MUST-3
#[test]
fn s14_chain() {
    let name = type_of(iface("nom"));
    assert_eq!(name.kind(), TypeKind::Chain);
    assert_eq!(name.lengths(), [Range::integers(1, 64)]);
    assert_eq!(
        name.patterns(),
        [Pattern {
            expression: "[a-zA-Z][a-zA-Z0-9_-]*".to_owned(),
            inverse: false
        }]
    );
    assert_eq!(name.typedef_name().as_deref(), Some("ex-types:nom-court"));
    let description = type_of(iface("description"));
    assert_eq!(description.lengths(), [Range::integers(0, 80)]);
    assert!(description.patterns().is_empty());
    assert_eq!(description.typedef_name(), None);
    assert!(type_of(iface("mtu")).lengths().is_empty());
}

// exigence: RFC7950-9.6.4.2-MUST-1, RFC7950-9.6.4.2-MUST-2
#[test]
fn s15_enumeration() {
    let state = type_of(iface("etat"));
    assert_eq!(state.kind(), TypeKind::Enumeration);
    assert_eq!(
        state.enumerations(),
        [("active".to_owned(), 1), ("inactive".to_owned(), 2)]
    );
    assert_eq!(state.typedef_name().as_deref(), Some("ex-types:etat-admin"));
    let action = type_of(n("/ex-reseau:reseau/regle/action"));
    assert_eq!(
        action.enumerations(),
        [
            ("permettre".to_owned(), 0),
            ("refuser".to_owned(), 1),
            ("journaliser".to_owned(), 2)
        ]
    );
    assert!(type_of(iface("mtu")).enumerations().is_empty());
}

// exigence: RFC7950-9.7.4.2-MUST-1, RFC7950-9.7.4.2-MUST-2
#[test]
fn s16_bits() {
    let flags = type_of(iface("drapeaux"));
    assert_eq!(flags.kind(), TypeKind::Bits);
    assert_eq!(
        flags.bits(),
        [
            ("a".to_owned(), 0),
            ("b".to_owned(), 1),
            ("c".to_owned(), 5)
        ]
    );
    // Bits déclarés dans un autre ordre que leurs positions : triés par position.
    assert_eq!(
        type_of(res("options")).bits(),
        [
            ("zeta".to_owned(), 0),
            ("mu".to_owned(), 2),
            ("alpha".to_owned(), 3)
        ]
    );
}

// exigence: RFC7950-9.12-MUST-1
#[test]
fn s17_union() {
    let speed = type_of(iface("vitesse"));
    assert_eq!(speed.kind(), TypeKind::Union);
    let kinds: Vec<TypeKind> = speed.union_members().iter().map(|m| m.kind()).collect();
    assert_eq!(kinds, [TypeKind::Uint32, TypeKind::Enumeration]);
    assert_eq!(
        speed.union_members()[1].enumerations(),
        [("auto".to_owned(), 0)]
    );
    let marker = type_of(res("repere")).union_members();
    assert_eq!(marker.len(), 2);
    assert_eq!(marker[0].kind(), TypeKind::Uint8);
    assert_eq!(marker[0].ranges(), [Range::integers(0, 9)]);
    assert_eq!(marker[1].kind(), TypeKind::Chain);
    assert!(type_of(iface("mtu")).union_members().is_empty());
}

// exigence: RFC7950-9.9.2-MUST-1, RFC7950-9.9.2-MUST-2
#[test]
fn s18_leafref() {
    let principal = type_of(iface("principale"));
    assert_eq!(principal.kind(), TypeKind::Leafref);
    assert_eq!(
        principal.leafref_path().as_deref(),
        Some("../../interface/nom")
    );
    let target = principal.leafref_target().expect("cible");
    assert_eq!(target, iface("nom"));
    assert_eq!(target.schema_path(), "/ex-reseau:reseau/interface/nom");
    assert!(principal.requires_instance());
    let mtu = type_of(iface("mtu"));
    assert_eq!(mtu.leafref_path(), None);
    assert_eq!(mtu.leafref_target(), None);
    assert!(!mtu.requires_instance());
}

// exigence: RFC7950-7.18.2-MUST-1, RFC7950-9.10.2-MUST-1, RFC7950-9.10.2-MUST-2
#[test]
fn s19_identityref() {
    let kind = type_of(iface("genre"));
    assert_eq!(kind.kind(), TypeKind::Identityref);
    let base = Identity::new_value("ex-types", "type-interface");
    assert_eq!(kind.bases_identityref(), std::slice::from_ref(&base));
    assert_eq!(
        ctx().identities_derived(&base),
        [
            Identity::new_value("ex-types", "boucle"),
            Identity::new_value("ex-types", "ethernet"),
            Identity::new_value("ex-types", "ethernet-rapide"),
        ]
    );
    assert_eq!(
        ctx().identities_derived(&Identity::new_value("ex-types", "ethernet")),
        [Identity::new_value("ex-types", "ethernet-rapide")]
    );
    assert!(
        ctx()
            .identities_derived(&Identity::new_value("ex-types", "ethernet-rapide"))
            .is_empty()
    );
    assert!(
        ctx()
            .identities_derived(&Identity::new_value("ex-types", "inconnue"))
            .is_empty()
    );
    assert_eq!(
        ctx().identity("ex-types", "ethernet"),
        Some(Identity::new_value("ex-types", "ethernet"))
    );
    assert_eq!(ctx().identity("ex-types", "absente"), None);
    assert_eq!(ctx().identity("absent", "ethernet"), None);
    assert_eq!(base.to_string(), "ex-types:type-interface");
    assert!(type_of(iface("mtu")).bases_identityref().is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn s20_empty_binary_instance() {
    assert_eq!(type_of(iface("boucle-locale")).kind(), TypeKind::Empty);
    assert_eq!(type_of(iface("cle-publique")).kind(), TypeKind::Binary);
    assert_eq!(
        type_of(iface("id-local")).kind(),
        TypeKind::InstanceIdentifier
    );
    assert!(type_of(iface("id-local")).requires_instance());
}

// exigence: RFC7950-7.3.4-MUST-1, RFC7950-7.6.1-MUST-3, RFC7950-7.7.2-MUST-3
#[test]
fn s21_effective_defaults() {
    assert_eq!(iface("mtu").defaults(), ["1500"]);
    // Défaut seulement dans le typedef.
    assert_eq!(iface("etat").defaults(), ["active"]);
    // Feuille obligatoire : le défaut du typedef n'est pas donné.
    assert!(n("/ex-reseau:reseau/surveillance/etat-requis").mandatory());
    assert_eq!(
        n("/ex-reseau:reseau/surveillance/etat-requis").defaults(),
        Vec::<String>::new()
    );
    assert_eq!(
        n("/ex-reseau:reseau/regle/action").defaults(),
        Vec::<String>::new()
    );
    // Plusieurs défauts : ordre des énoncés (pas l'ordre alphabétique).
    assert_eq!(res("serveurs").defaults(), ["198.51.100.9", "198.51.100.1"]);
    assert_eq!(iface("description").defaults(), Vec::<String>::new());
    assert_eq!(iface("vlan").defaults(), ["1"]);
    assert_eq!(iface("vlans").defaults(), Vec::<String>::new());
    assert_eq!(iface("poids").defaults(), Vec::<String>::new());
    assert_eq!(res("interface").defaults(), Vec::<String>::new());
    assert_eq!(
        named_child(res("interface"), "mode").defaults(),
        Vec::<String>::new()
    );
}

// exigence: RFC7950-7.9.3-MUST-1, RFC7950-7.9.3-MUST-2, RFC7950-7.9.4-MUST-1
#[test]
fn s22_choice() {
    let mode = named_child(res("interface"), "mode");
    let access = named_child(mode, "acces");
    assert_eq!(mode.case_default_value(), Some(access));
    assert_eq!(mode.case_default_value().map(|c| c.name()), Some("acces"));
    let media = named_child(n("/ex-reseau:reseau"), "media");
    assert_eq!(media.kind(), NodeKind::Choice);
    assert!(media.mandatory());
    assert_eq!(media.case_default_value(), None);
    assert!(!mode.mandatory());
    assert_eq!(names(&media.children()), ["cuivre", "fibre"]);
    assert_eq!(iface("mtu").case_default_value(), None);
}

// exigence: RFC7950-7.6.5-MUST-3, RFC7950-7.7.5-MUST-1, BRIEF-TEST-3
#[test]
fn s23_mandatory_min_max() {
    assert!(n("/ex-reseau:reseau/regle/action").mandatory());
    assert!(n("/ex-reseau:reseau/surveillance/seuil").mandatory());
    assert!(!iface("mtu").mandatory());
    assert!(!res("surveillance").mandatory());
    assert_eq!(res("groupes").max_elements(), Some(8));
    assert_eq!(res("groupes").min_elements(), 0);
    assert_eq!(iface("vlans").max_elements(), None);
    assert_eq!(iface("vlans").min_elements(), 0);
    assert_eq!(res("voisin").min_elements(), 1);
    assert_eq!(res("voisin").max_elements(), None);
    assert_eq!(iface("mtu").min_elements(), 0);
    assert_eq!(iface("mtu").max_elements(), None);
}

// exigence: RFC7950-9.1-MUST-2, RFC7950-9.3.2-MUST-1
#[test]
fn s24_canonize_integers_decimal_booleans() {
    let mtu = iface("mtu");
    let v = canonical(mtu, "+1500");
    assert_eq!(
        v,
        CanonicalValue {
            text: "1500".to_owned(),
            kind: TypeKind::Uint16,
            union_member: None
        }
    );
    accepted(mtu, "0068", "68");
    accepted(mtu, "9216", "9216");
    accepted(mtu, "68", "68");
    for bad in [
        "9217", "67", "0x10", "", "-1", " 1500", "1500 ", "1_5", "1.5", "abc", "70000",
    ] {
        refused(mtu, bad);
    }
    let weight = iface("poids");
    let v = canonical(weight, "1.50");
    assert_eq!(v.text, "1.5");
    assert_eq!(v.kind, TypeKind::Decimal64 { digits: 2 });
    accepted(weight, "7", "7.0");
    accepted(weight, "0", "0.0");
    accepted(weight, "-0.0", "0.0");
    accepted(weight, "+7.25", "7.25");
    accepted(weight, "10000", "10000.0");
    accepted(weight, "007.100", "7.1");
    accepted(weight, "007.50", "7.5");
    accepted(weight, "1.500", "1.5");
    accepted(weight, "1.20", "1.2");
    accepted(weight, "12.340", "12.34");
    accepted(weight, "-0", "0.0");
    accepted(weight, "+1.5", "1.5");
    accepted(weight, "00.5", "0.5");
    for bad in [
        "1.234", "10000.01", "-1", ".5", "5.", "1,5", "", "abc", "1e3", "NaN", " 1.5", "1.2345",
    ] {
        refused(weight, bad);
    }
    let offset = res("decalage");
    accepted(offset, "-128", "-128");
    accepted(offset, "127", "127");
    accepted(offset, "-0", "0");
    accepted(offset, "+5", "5");
    refused(offset, "128");
    refused(offset, "-129");
    let counter = n("/ex-reseau:reseau/etat/compteur");
    accepted(counter, "18446744073709551615", "18446744073709551615");
    refused(counter, "18446744073709551616");
    refused(counter, "-1");
    let active = res("actif");
    accepted(active, "true", "true");
    accepted(active, "false", "false");
    assert_eq!(canonical(active, "true").kind, TypeKind::Boolean);
    for bad in ["True", "1", "0", "", "oui", " true"] {
        refused(active, bad);
    }
    // Un nœud qui n'est pas une feuille refuse toute valeur.
    refused(res("interface"), "x");
}

// exigence: RFC7950-9.4.4-MUST-1
#[test]
fn s25_canonize_strings_enum_bits() {
    let description = iface("description");
    let eighty = "é".repeat(80);
    assert_eq!(eighty.len(), 160);
    accepted(description, &eighty, &eighty);
    refused(description, &"é".repeat(81));
    accepted(description, "", "");
    refused(description, "a\0b");
    accepted(description, "  espaces  ", "  espaces  ");
    let name = iface("nom");
    accepted(name, "eth_0-a", "eth_0-a");
    accepted(name, &"a".repeat(64), &"a".repeat(64));
    refused(name, &"a".repeat(65));
    refused(name, "");
    refused(name, "0eth");
    refused(name, "eth 0");

    let state = iface("etat");
    accepted(state, "active", "active");
    accepted(state, "inactive", "inactive");
    assert_eq!(canonical(state, "active").kind, TypeKind::Enumeration);
    refused(state, "Active");
    refused(state, "1");
    refused(state, "");

    let flags = iface("drapeaux");
    accepted(flags, "c a", "a c");
    accepted(flags, "c b a", "a b c");
    accepted(flags, "a", "a");
    accepted(flags, "", "");
    refused(flags, "d");
    refused(flags, "a a");
    refused(flags, "a d");
    assert_eq!(canonical(flags, "b").kind, TypeKind::Bits);
    // Tri par position, pas par nom ni dans l'ordre de la valeur.
    accepted(res("options"), "alpha zeta mu", "zeta mu alpha");
    accepted(res("options"), "mu alpha", "mu alpha");
}

// exigence: RFC7950-9.10.3-MUST-1, RFC7950-9.12-MUST-1
#[test]
fn s26_canonize_union_identityref() {
    let speed = iface("vitesse");
    let v = canonical(speed, "100");
    assert_eq!(v.text, "100");
    assert_eq!(v.kind, TypeKind::Uint32);
    assert_eq!(v.union_member, Some(0));
    let v = canonical(speed, "auto");
    assert_eq!(v.text, "auto");
    assert_eq!(v.kind, TypeKind::Enumeration);
    assert_eq!(v.union_member, Some(1));
    for bad in ["-1", "4294967296", "Auto", "", "autre"] {
        refused(speed, bad);
    }
    // Union à membres qui se recouvrent : le premier qui accepte gagne.
    let marker = res("repere");
    let v = canonical(marker, "007");
    assert_eq!(v.text, "7");
    assert_eq!(v.kind, TypeKind::Uint8);
    assert_eq!(v.union_member, Some(0));
    let v = canonical(marker, "70");
    assert_eq!(v.text, "70");
    assert_eq!(v.kind, TypeKind::Chain);
    assert_eq!(v.union_member, Some(1));
    refused(marker, "");
    refused(marker, "abcdef");
    assert_eq!(canonical(iface("mtu"), "1500").union_member, None);

    let kind = iface("genre");
    let v = canonical(kind, "ex-types:ethernet-rapide");
    assert_eq!(v.text, "ex-types:ethernet-rapide");
    assert_eq!(v.kind, TypeKind::Identityref);
    accepted(kind, "ex-types:ethernet", "ex-types:ethernet");
    accepted(kind, "ex-types:boucle", "ex-types:boucle");
    refused(kind, "ex-types:type-interface");
    refused(kind, "ex-inconnu:x");
    refused(kind, "ex-types:inconnue");
    refused(kind, "ethernet");
    refused(kind, "");
}

// exigence: BRIEF-TEST-3
#[test]
fn s27_canonize_leafref_empty_binary() {
    let principal = iface("principale");
    let v = canonical(principal, "eth0");
    assert_eq!(v.text, "eth0");
    assert_eq!(v.kind, TypeKind::Chain);
    assert_eq!(v.union_member, None);
    refused(principal, "0eth");
    refused(principal, "");
    refused(principal, &"a".repeat(65));

    let iteration = iface("boucle-locale");
    let v = canonical(iteration, "");
    assert_eq!(v.text, "");
    assert_eq!(v.kind, TypeKind::Empty);
    refused(iteration, "x");

    let key = iface("cle-publique");
    let v = canonical(key, "AAEC");
    assert_eq!(v.text, "AAEC");
    assert_eq!(v.kind, TypeKind::Binary);
    accepted(key, "AA EC", "AAEC");
    accepted(key, "AAE=", "AAE=");
    accepted(key, "", "");
    refused(key, "***");
    refused(key, "AAE");

    let id_local = iface("id-local");
    let valid = "/ex-reseau:reseau/interface[nom='eth0']/mtu";
    let v = canonical(id_local, valid);
    assert_eq!(v.text, valid);
    assert_eq!(v.kind, TypeKind::InstanceIdentifier);
    refused(id_local, "/ex-reseau:absent");
    refused(id_local, "pas un chemin");
}

// exigence: BRIEF-TEST-3
#[test]
fn s28_when_and_roots() {
    assert!(iface("role").a_condition_when());
    assert!(!iface("mtu").a_condition_when());
    assert!(!iface("etat").a_condition_when());
    let roots = ctx().roots();
    let paths: BTreeSet<String> = roots.iter().map(|r| r.schema_path()).collect();
    assert_eq!(
        paths,
        BTreeSet::from([
            "/ex-option:securite".to_owned(),
            "/ex-reseau:journal".to_owned(),
            "/ex-reseau:reseau".to_owned(),
        ])
    );
    assert_eq!(roots.len(), 3);
    // Tri par nom de module.
    assert_eq!(roots[0].module(), "ex-option");
    for r in &roots {
        assert!(r.kind().is_data_node());
        assert!(r.module() != "ex-types");
        assert_eq!(r.parent(), None);
    }
}
