//! Tests d'acceptation verrouillés (WP315T) : la mémoire de service de `nos-services` (équivalent de
//! FASTMAP), selon le contrat WP302 §4 (version finale : mémoire **par instance**, annexes `NOSI`,
//! export `NOSM`, `ModificationInstance::position`, dernier effet gagnant, `record` strict).
//!
//! Le modèle d'équipement `t-device_ref` est inventé et écrit ci-dessous. Les tests n'utilisent que l'API
//! publique : `ServiceMemory`, `ModificationInstance`, `NetModifications`, `IdInstance`,
//! `DevicesState`, `Effects::new`, `DeviceEffect`, `OperationTemplate`, `ServiceError`, et
//! les types de `nos-data`.
//!
//! Points laissés libres (le contrat ne les fixe pas, les tests ne les regardent donc pas) : le
//! traitement des feuilles clés (`name`, `seq`) dans `modifications` et `counter` ; la forme exacte de
//! la position d'origine d'une entrée déplacée ; le compteur d'un nœud préexistant dont la dernière
//! instance vient de partir (`None` ou `Some(1)`) ; les octets au-delà de leur en-tête.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::diff::diff;
use nos_data::value::DataValue;
use nos_services::errors::ServiceError;
use nos_services::memory::{
    DevicesState, IdInstance, ServiceMemory, ModificationInstance, NetModifications,
};
use nos_services::template::OperationTemplate;
use nos_services::template::OperationTemplate::{Creation, Merge, WithoutCreation, Deletion};
use nos_services::template::evaluation::{DeviceEffect, Effects, PositionInsertion};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const T_DEVICE: &str = r#"
module t-equip {
  yang-version 1.1; namespace "urn:nos:test:equip"; prefix te;
  container systeme { leaf nom-hote { type string; } }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
    leaf mtu { type uint16 { range "68..9216"; } }
    leaf-list groupes { type string; ordered-by user; }
    container surveillance { presence "surveillance active"; leaf seuil { type uint8; } }
  }
  list vrf {
    key nom;
    leaf nom { type string; }
    leaf rd { type string; }
    leaf-list cibles { type string; }
  }
  list regle {
    key seq; ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }
}
"#;

// --- Aides (aucune assertion ici : elles sont toutes dans les tests) ---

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

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ContextBuilder::new()
            .add_module_text(T_DEVICE, FormatSource::Yang)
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

fn empty() -> DataTree {
    DataTree::new(ctx())
}

/// Construit une config d'équipement pas à pas.
struct Cfg(DataTree);

impl Cfg {
    fn new() -> Cfg {
        Cfg(empty())
    }

    fn leaf(mut self, path: &str, text: &str) -> Cfg {
        self.0.define_text(&p(path), text).expected();
        self
    }

    fn end(self) -> DataTree {
        self.0
    }
}

fn configs(items: Vec<(&str, DataTree)>) -> DevicesState {
    items
        .into_iter()
        .map(|(name, a)| (name.to_owned(), a))
        .collect()
}

fn ifc(n: &str) -> String {
    format!("/t-equip:interface[nom='{n}']")
}

fn mtu(n: &str) -> String {
    format!("{}/mtu", ifc(n))
}

fn desc(n: &str) -> String {
    format!("{}/description", ifc(n))
}

fn group(n: &str, g: &str) -> String {
    format!("{}/groupes[.='{g}']", ifc(n))
}

fn threshold(n: &str) -> String {
    format!("{}/surveillance/seuil", ifc(n))
}

fn vrf(n: &str) -> String {
    format!("/t-equip:vrf[nom='{n}']")
}

fn rd(n: &str) -> String {
    format!("{}/rd", vrf(n))
}

fn target(n: &str, c: &str) -> String {
    format!("{}/cibles[.='{c}']", vrf(n))
}

fn rule(k: u32) -> String {
    format!("/t-equip:regle[seq='{k}']")
}

fn id(name: &str) -> IdInstance {
    IdInstance::from_path(&p(&format!("/l3vpn:vpn[name='{name}']")))
}

fn set_of(ids: &[&IdInstance]) -> BTreeSet<IdInstance> {
    ids.iter().map(|i| (*i).clone()).collect()
}

fn effective(eq: &str, path: &str, op: OperationTemplate, value: Option<DataValue>) -> DeviceEffect {
    DeviceEffect {
        device: eq.to_owned(),
        path: p(path),
        operation: op,
        value,
        insertion: None,
    }
}

fn effective_pos(
    eq: &str,
    path: &str,
    op: OperationTemplate,
    position: PositionInsertion,
) -> DeviceEffect {
    DeviceEffect {
        insertion: Some(position),
        ..effective(eq, path, op, None)
    }
}

fn u16v(n: u16) -> Option<DataValue> {
    Some(DataValue::Uint16(n))
}

fn txt(s: &str) -> Option<DataValue> {
    Some(DataValue::Chain(s.to_owned()))
}

fn rec(
    m: &mut ServiceMemory,
    instance: &IdInstance,
    c: &mut DevicesState,
    effects: Vec<DeviceEffect>,
) -> NetModifications {
    m.record(instance, c, &Effects::new(effects))
        .expected()
}

fn value(c: &DevicesState, eq: &str, path: &str) -> Option<DataValue> {
    c.get(eq)
        .and_then(|a| a.obtain(&p(path)))
        .and_then(|v| v.value().cloned())
}

fn exists(c: &DevicesState, eq: &str, path: &str) -> bool {
    c.get(eq).and_then(|a| a.obtain(&p(path))).is_some()
}

fn counter(m: &ServiceMemory, eq: &str, path: &str) -> Option<u32> {
    m.counter(eq, &p(path))
}

fn ptrs(m: &ServiceMemory, eq: &str, path: &str) -> BTreeSet<IdInstance> {
    m.back_pointers(eq, &p(path))
}

/// Les numéros `seq` des entrées de `rule`, dans l'ordre de la liste.
fn order_rules(c: &DevicesState, eq: &str) -> Vec<String> {
    let mut output = Vec::new();
    if let Some(a) = c.get(eq) {
        for (path, view) in a.browse() {
            if view.name() != "regle" || path.depth() != 1 {
                continue;
            }
            if let Some(Predicate::Keys(keys)) = path.last_step().map(|e| e.predicate.clone())
            {
                output.extend(keys.into_iter().map(|(_, v)| v));
            }
        }
    }
    output
}

/// Retire les feuilles clés (`name`, `seq`) : le contrat ne dit pas si la mémoire les compte.
fn without_keys(modifications: Vec<ModificationInstance>) -> Vec<ModificationInstance> {
    modifications
        .into_iter()
        .filter(|m| {
            m.path
                .last_step()
                .is_some_and(|e| e.name != "nom" && e.name != "seq")
        })
        .collect()
}

fn find(
    modifications: &[ModificationInstance],
    eq: &str,
    path: &str,
) -> Option<ModificationInstance> {
    let wanted = p(path);
    modifications
        .iter()
        .find(|m| m.device == eq && m.path == wanted)
        .cloned()
}

/// Le résumé comparable d'une modification : équipement, chemin, opération, valeur, valeur d'origine.
type Summary = (
    String,
    DataPath,
    OperationTemplate,
    Option<DataValue>,
    Option<DataValue>,
);

fn summary(modifications: &[ModificationInstance]) -> Vec<Summary> {
    modifications
        .iter()
        .map(|m| {
            (
                m.device.clone(),
                m.path.clone(),
                m.operation,
                m.value.clone(),
                m.value_origin.clone(),
            )
        })
        .collect()
}

fn expected(
    eq: &str,
    path: &str,
    op: OperationTemplate,
    v: Option<DataValue>,
    origin: Option<DataValue>,
) -> Summary {
    (eq.to_owned(), p(path), op, v, origin)
}

/// Rejoue une liste de modifications sur les configs (vue inverse de `get-modifications`). Les
/// feuilles clés sont sautées (elles naissent avec leur entrée).
fn replay(c: &mut DevicesState, modifications: &[ModificationInstance]) {
    for m in modifications {
        if m.path
            .last_step()
            .is_some_and(|e| e.name == "nom" || e.name == "seq")
        {
            continue;
        }
        let Some(a) = c.get_mut(&m.device) else {
            panic!("équipement {} absent des configs", m.device);
        };
        match (m.operation, &m.value) {
            (Deletion, _) => {
                a.delete(&m.path).expected();
            }
            (_, Some(v)) => a.define_leaf(&m.path, v.clone()).expected(),
            (_, None) => {
                a.create(&m.path).expected();
            }
        }
    }
}

fn corrupted_entry(r: &Result<ServiceMemory, ServiceError>) -> bool {
    matches!(r, Err(ServiceError::CorruptedMemory { .. }))
}

fn bytes_with_version(bytes: &[u8], version: u16) -> Vec<u8> {
    let mut o = bytes.to_vec();
    o[4..6].copy_from_slice(&version.to_be_bytes());
    o
}

/// Une mémoire de deux instances (`v1`, `v2`) qui partagent une VRF et une valeur d'origine, et les
/// configs correspondantes.
fn memory_example() -> (ServiceMemory, DevicesState, IdInstance, IdInstance) {
    let mut c = configs(vec![
        ("r1", Cfg::new().leaf(&mtu("e0"), "1500").end()),
        ("r2", empty()),
    ]);
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &mtu("e0"), Merge, u16v(9000)),
            effective("r2", &vrf("A"), Creation, None),
            effective("r2", &rd("A"), Creation, txt("65000:1")),
        ],
    );
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![
            effective("r2", &vrf("A"), Creation, None),
            effective("r2", &rd("A"), Creation, txt("65000:1")),
            effective("r2", &vrf("B"), Creation, None),
        ],
    );
    (m, c, i1, i2)
}

// --- Création, inverse, partage ---

// exigence: NSO-SERVICE-REFCOUNT-01, NSO-SERVICE-REFCOUNT-04
#[test]
fn memory_simple_creation() {
    let mut c = configs(vec![("r1", empty())]);
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    let net = rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Creation, None),
            effective("r1", &mtu("e0"), Creation, u16v(1500)),
            effective("r1", &desc("e0"), Creation, txt("uplink")),
        ],
    );
    assert!(exists(&c, "r1", &ifc("e0")));
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(value(&c, "r1", &desc("e0")), txt("uplink"));
    assert_eq!(counter(&m, "r1", &ifc("e0")), Some(1));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(1));
    assert_eq!(counter(&m, "r1", &desc("e0")), Some(1));
    assert_eq!(ptrs(&m, "r1", &ifc("e0")), set_of(&[&i1]));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), set_of(&[&i1]));
    assert!(m.contains(&i1));
    assert_eq!(m.instances(), vec![i1.clone()]);
    let touches: Vec<&String> = net.differences().keys().collect();
    assert_eq!(touches, vec!["r1"]);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-DELETE-01
#[test]
fn memory_inverse_cleanup() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new()
            .leaf(&rd("autre"), "1:1")
            .leaf(&mtu("e9"), "1500")
            .end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Creation, None),
            effective("r1", &mtu("e0"), Creation, u16v(1500)),
            effective("r1", &desc("e0"), Creation, txt("uplink")),
        ],
    );
    let after = c.clone();
    assert_ne!(after, prior);
    let net = m.inverse(&i1, &mut c).expected();
    // La config est exactement celle d'avant : ni reste, ni nœud étranger touché.
    assert_eq!(c, prior);
    assert!(!m.contains(&i1));
    assert!(m.instances().is_empty());
    assert_eq!(counter(&m, "r1", &ifc("e0")), None);
    assert_eq!(counter(&m, "r1", &mtu("e0")), None);
    assert_eq!(counter(&m, "r1", &desc("e0")), None);
    assert!(ptrs(&m, "r1", &ifc("e0")).is_empty());
    assert_eq!(m, ServiceMemory::new_value());
    // La différence nette de l'inverse est celle de `diff(après, prior)`.
    let expected_diff = diff(&after["r1"], &prior["r1"]).expected();
    assert_eq!(net.differences().get("r1"), Some(&expected_diff));
}

// exigence: NSO-SERVICE-REFCOUNT-03, NSO-SERVICE-REFCOUNT-06, NSO-SERVICE-DELETE-02
#[test]
fn memory_shared_two_instances() {
    let initial = configs(vec![("r1", empty())]);
    let mut c = initial.clone();
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    let effects = || {
        vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r1", &rd("A"), Creation, txt("65000:1")),
            effective("r1", &target("A", "65000:1"), Creation, txt("65000:1")),
        ]
    };
    rec(&mut m, &i1, &mut c, effects());
    let after_i1 = c.clone();
    rec(&mut m, &i2, &mut c, effects());
    // Mêmes valeurs : la config ne change pas ; compteur 2 sur la liste et les feuilles.
    assert_eq!(c, after_i1);
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(counter(&m, "r1", &rd("A")), Some(2));
    assert_eq!(counter(&m, "r1", &target("A", "65000:1")), Some(2));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i1, &i2]));

    // La première instance partie laisse la VRF en place.
    let net = m.inverse(&i1, &mut c).expected();
    assert_eq!(c, after_i1);
    assert!(net.differences().is_empty());
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(counter(&m, "r1", &rd("A")), Some(1));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i2]));
    assert!(!m.contains(&i1));

    // La dernière la supprime.
    m.inverse(&i2, &mut c).expected();
    assert_eq!(c, initial);
    assert_eq!(counter(&m, "r1", &vrf("A")), None);
    assert_eq!(counter(&m, "r1", &rd("A")), None);
    assert_eq!(m, ServiceMemory::new_value());
}

// exigence: NSO-SERVICE-REFCOUNT-03
#[test]
fn memory_shared_three_instances() {
    let initial = configs(vec![("r1", empty())]);
    let mut c = initial.clone();
    let mut m = ServiceMemory::new_value();
    let (i1, i2, i3) = (id("v1"), id("v2"), id("v3"));
    for i in [&i1, &i2, &i3] {
        rec(
            &mut m,
            i,
            &mut c,
            vec![
                effective("r1", &vrf("A"), Merge, None),
                effective("r1", &rd("A"), Merge, txt("65000:1")),
            ],
        );
    }
    let complete = c.clone();
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(3));
    assert_eq!(counter(&m, "r1", &rd("A")), Some(3));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i1, &i2, &i3]));

    m.inverse(&i2, &mut c).expected();
    assert_eq!(c, complete);
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(counter(&m, "r1", &rd("A")), Some(2));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i1, &i3]));

    m.inverse(&i1, &mut c).expected();
    assert_eq!(c, complete);
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i3]));

    m.inverse(&i3, &mut c).expected();
    assert_eq!(c, initial);
    assert_eq!(counter(&m, "r1", &vrf("A")), None);
    assert_eq!(counter(&m, "r1", &rd("A")), None);
}

// exigence: NSO-SERVICE-REFCOUNT-01
#[test]
fn memory_preexisting_node_never_deleted() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new()
            .leaf(&mtu("e0"), "1500")
            .leaf(&desc("e0"), "d")
            .end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    let net = rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Merge, None),
            effective("r1", &mtu("e0"), Merge, u16v(1500)),
        ],
    );
    // Mêmes valeurs : rien ne change, rien n'est modifié par l'instance.
    assert_eq!(c, prior);
    assert!(net.differences().is_empty());
    assert!(without_keys(m.modifications(&i1).expected()).is_empty());
    // Une référence hors service (le nœud existait) plus l'instance.
    assert_eq!(counter(&m, "r1", &ifc("e0")), Some(2));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), set_of(&[&i1]));

    // Une seconde instance : 3.
    let i2 = id("v2");
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![effective("r1", &mtu("e0"), Merge, u16v(1500))],
    );
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(3));
    m.inverse(&i2, &mut c).expected();
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(2));

    // L'inverse ne supprime rien de ce qui existait.
    m.inverse(&i1, &mut c).expected();
    assert_eq!(c, prior);
    assert!(exists(&c, "r1", &ifc("e0")));
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(value(&c, "r1", &desc("e0")), txt("d"));
    assert!(ptrs(&m, "r1", &mtu("e0")).is_empty());
    assert!(matches!(counter(&m, "r1", &mtu("e0")), None | Some(1)));
}

// exigence: NSO-SERVICE-FASTMAP-02, BRIEF-SIG-1
#[test]
fn memory_overwrite_origin_value() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &mtu("e0"), Merge, u16v(9000)),
            effective("r1", &desc("e0"), Merge, txt("nouvelle")),
        ],
    );
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(counter(&m, "r1", &desc("e0")), Some(1));
    let modifications = m.modifications(&i1).expected();
    // La valeur d'origine est consignée ; une feuille qui n'existait pas n'en a pas.
    assert_eq!(
        find(&modifications, "r1", &mtu("e0")).map(|x| (x.operation, x.value, x.value_origin)),
        Some((Merge, u16v(9000), u16v(1500)))
    );
    assert_eq!(
        find(&modifications, "r1", &desc("e0")).map(|x| (x.operation, x.value, x.value_origin)),
        Some((Creation, txt("nouvelle"), None))
    );

    m.inverse(&i1, &mut c).expected();
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(1500));
    assert!(!exists(&c, "r1", &desc("e0")));
    assert_eq!(c, prior);
}

// exigence: NSO-SERVICE-DELETE-01, BRIEF-SIG-1
#[test]
fn memory_deletion_existing_subtree() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new()
            .leaf(&mtu("e0"), "1500")
            .leaf(&desc("e0"), "d")
            .leaf(&group("e0", "a"), "a")
            .leaf(&group("e0", "b"), "b")
            .leaf(&group("e0", "c"), "c")
            .leaf(&threshold("e0"), "3")
            .leaf(&mtu("e1"), "9000")
            .end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Deletion, None),
            effective("r1", &mtu("e1"), Deletion, None),
        ],
    );
    assert!(!exists(&c, "r1", &ifc("e0")));
    assert!(!exists(&c, "r1", &mtu("e0")));
    assert!(exists(&c, "r1", &ifc("e1")));
    assert!(!exists(&c, "r1", &mtu("e1")));
    assert_eq!(ptrs(&m, "r1", &ifc("e0")), set_of(&[&i1]));

    // Vue directe : une seule entrée pour le sous-arbre supprimé.
    let modifications = m.modifications(&i1).expected();
    assert_eq!(
        find(&modifications, "r1", &ifc("e0")).map(|x| x.operation),
        Some(Deletion)
    );
    assert_eq!(
        find(&modifications, "r1", &mtu("e1")).map(|x| x.operation),
        Some(Deletion)
    );
    assert!(find(&modifications, "r1", &mtu("e0")).is_none());

    // Vue inverse : le sous-arbre est recréé nœud par nœud, parents avant enfants, valeurs comprises.
    let inverse = m.inverse_modifications(&i1).expected();
    assert_eq!(
        find(&inverse, "r1", &ifc("e0")).map(|x| x.operation),
        Some(Creation)
    );
    assert_eq!(
        find(&inverse, "r1", &mtu("e0")).map(|x| (x.operation, x.value)),
        Some((Creation, u16v(1500)))
    );
    assert_eq!(
        find(&inverse, "r1", &desc("e0")).map(|x| (x.operation, x.value)),
        Some((Creation, txt("d")))
    );
    assert_eq!(
        find(&inverse, "r1", &group("e0", "b")).map(|x| (x.operation, x.value)),
        Some((Creation, txt("b")))
    );
    assert_eq!(
        find(&inverse, "r1", &threshold("e0")).map(|x| (x.operation, x.value)),
        Some((Creation, Some(DataValue::Uint8(3))))
    );
    assert_eq!(
        find(&inverse, "r1", &mtu("e1")).map(|x| (x.operation, x.value)),
        Some((Creation, u16v(9000)))
    );
    let pos = |path: &str| {
        let wanted = p(path);
        inverse.iter().position(|x| x.path == wanted)
    };
    assert!(pos(&ifc("e0")) < pos(&mtu("e0")));
    // Rejouée, la vue inverse redonne les configs d'avant.
    let mut replayed = c.clone();
    replay(&mut replayed, &inverse);
    assert_eq!(replayed, prior);

    // L'inverse restaure tout : feuilles, entrées de liste, ordre de la liste de feuilles.
    m.inverse(&i1, &mut c).expected();
    assert_eq!(c, prior);
    assert_eq!(value(&c, "r1", &threshold("e0")), Some(DataValue::Uint8(3)));
    assert_eq!(value(&c, "r1", &group("e0", "c")), txt("c"));
}

// exigence: NSO-SERVICE-REFCOUNT-08, NSO-SERVICE-MODIFY-04
#[test]
fn memory_different_values_last_applied() {
    // A. La feuille préexiste (1500) : I1 pose 1400, puis I2 pose 9000.
    let mut c = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![effective("r1", &mtu("e0"), Merge, u16v(1400))],
    );
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(1400));
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![effective("r1", &mtu("e0"), Merge, u16v(9000))],
    );
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(3));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), set_of(&[&i1, &i2]));

    // I1 référence encore la feuille : retirer I2 ne la ramène pas à 1400 (ni à 1500).
    m.inverse(&i2, &mut c).expected();
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), set_of(&[&i1]));

    // La valeur d'origine revient quand la dernière instance part.
    m.inverse(&i1, &mut c).expected();
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(1500));
    assert_eq!(c, prior);

    // B. La feuille n'existait pas : retirer l'écrivain le plus récent laisse la valeur, puis tout part.
    let initial_b = configs(vec![("r1", empty())]);
    let mut cb = initial_b.clone();
    let mut mb = ServiceMemory::new_value();
    let (i3, i4) = (id("v3"), id("v4"));
    rec(
        &mut mb,
        &i3,
        &mut cb,
        vec![effective("r1", &mtu("e0"), Merge, u16v(1400))],
    );
    rec(
        &mut mb,
        &i4,
        &mut cb,
        vec![effective("r1", &mtu("e0"), Merge, u16v(9000))],
    );
    assert_eq!(value(&cb, "r1", &mtu("e0")), u16v(9000));
    mb.inverse(&i4, &mut cb).expected();
    assert_eq!(value(&cb, "r1", &mtu("e0")), u16v(9000));
    mb.inverse(&i3, &mut cb).expected();
    assert_eq!(cb, initial_b);

    // C. Même chose en retirant d'abord le premier écrivain : la valeur reste 9000 jusqu'au bout.
    let mut cc = initial_b.clone();
    let mut mc = ServiceMemory::new_value();
    rec(
        &mut mc,
        &i3,
        &mut cc,
        vec![effective("r1", &mtu("e0"), Merge, u16v(1400))],
    );
    rec(
        &mut mc,
        &i4,
        &mut cc,
        vec![effective("r1", &mtu("e0"), Merge, u16v(9000))],
    );
    mc.inverse(&i3, &mut cc).expected();
    assert_eq!(value(&cc, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(ptrs(&mc, "r1", &mtu("e0")), set_of(&[&i4]));
    mc.inverse(&i4, &mut cc).expected();
    assert_eq!(cc, initial_b);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-REFCOUNT-08
#[test]
fn memory_same_node_two_effects_last_wins() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &mtu("e0"), Merge, u16v(1400)),
            effective("r1", &mtu("e0"), Merge, u16v(9000)),
        ],
    );
    // Le dernier effet gagne ; la valeur d'origine est celle d'avant l'instance ; une seule entrée ;
    // un seul pointeur, donc compteur 2 (et non 3).
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(9000));
    assert_eq!(counter(&m, "r1", &mtu("e0")), Some(2));
    let modifications = m.modifications(&i1).expected();
    let on_leaf: Vec<Summary> = summary(&modifications)
        .into_iter()
        .filter(|r| r.1 == p(&mtu("e0")))
        .collect();
    assert_eq!(
        on_leaf,
        vec![expected("r1", &mtu("e0"), Merge, u16v(9000), u16v(1500))]
    );
    m.inverse(&i1, &mut c).expected();
    assert_eq!(c, prior);
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-SERVICE-REFCOUNT-01
#[test]
fn memory_without_creation() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            // Le nœud existe : l'effet s'applique et l'instance le référence.
            effective("r1", &mtu("e0"), WithoutCreation, u16v(9000)),
            // Le nœud n'existe pas : l'effet est ignoré, rien n'est créé ni référencé.
            effective("r1", &desc("e0"), WithoutCreation, txt("x")),
            effective("r1", &ifc("e5"), WithoutCreation, None),
        ],
    );
    assert_eq!(value(&c, "r1", &mtu("e0")), u16v(9000));
    assert!(!exists(&c, "r1", &desc("e0")));
    assert!(!exists(&c, "r1", &ifc("e5")));
    assert_eq!(ptrs(&m, "r1", &mtu("e0")), set_of(&[&i1]));
    assert!(ptrs(&m, "r1", &desc("e0")).is_empty());
    assert_eq!(counter(&m, "r1", &desc("e0")), None);
    assert_eq!(counter(&m, "r1", &ifc("e5")), None);
    m.inverse(&i1, &mut c).expected();
    assert_eq!(c, prior);
}

// --- get-modifications ---

// exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-02
#[test]
fn memory_get_modifications() {
    let mut c = configs(vec![
        ("r1", empty()),
        ("r2", empty()),
        ("r3", Cfg::new().leaf(&mtu("e1"), "1500").end()),
    ]);
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    // I2 crée la VRF A en premier : I1 la partage ensuite.
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![
            effective("r2", &vrf("A"), Creation, None),
            effective("r2", &rd("A"), Creation, txt("65000:1")),
        ],
    );
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Creation, None),
            effective("r1", &mtu("e0"), Creation, u16v(1500)),
            effective("r2", &vrf("A"), Merge, None),
            effective("r2", &rd("A"), Merge, txt("65000:1")),
            effective("r3", &mtu("e1"), Merge, u16v(9000)),
            effective("r3", &desc("e1"), Merge, txt("x")),
        ],
    );
    let modifications = m.modifications(&i1).expected();
    // Triée par (équipement, chemin).
    assert!(
        modifications
            .windows(2)
            .all(|w| (&w[0].device, &w[0].path) <= (&w[1].device, &w[1].path))
    );
    // Comme si I1 était seule : la VRF partagée y est, en création, avec I2 déjà passée.
    assert_eq!(
        summary(&without_keys(modifications)),
        vec![
            expected("r1", &ifc("e0"), Creation, None, None),
            expected("r1", &mtu("e0"), Creation, u16v(1500), None),
            expected("r2", &vrf("A"), Creation, None, None),
            expected("r2", &rd("A"), Creation, txt("65000:1"), None),
            expected("r3", &desc("e1"), Creation, txt("x"), None),
            expected("r3", &mtu("e1"), Merge, u16v(9000), u16v(1500)),
        ]
    );
    // Et rien de ce que fait I2 seule.
    let modifications_i2 = without_keys(m.modifications(&i2).expected());
    assert_eq!(
        summary(&modifications_i2),
        vec![
            expected("r2", &vrf("A"), Creation, None, None),
            expected("r2", &rd("A"), Creation, txt("65000:1"), None),
        ]
    );
}

// exigence: NSO-SERVICE-GETMODS-04
#[test]
fn memory_get_modifications_inverse() {
    let mut c = configs(vec![
        ("r1", empty()),
        ("r2", Cfg::new().leaf(&rd("B"), "1").end()),
    ]);
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    // I2 touche d'autres nœuds : son travail n'est pas dans la vue inverse de I1.
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![effective("r2", &vrf("C"), Creation, None)],
    );
    let before_i1 = c.clone();
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Creation, None),
            effective("r1", &mtu("e0"), Creation, u16v(1500)),
            effective("r2", &rd("B"), Merge, txt("9")),
            effective("r2", &target("B", "t"), Creation, txt("t")),
            effective("r2", &vrf("D"), Creation, None),
            effective("r2", &rd("D"), Creation, txt("7")),
        ],
    );
    let after_i1 = c.clone();
    let memory_before = m.clone();
    let inverse = m.inverse_modifications(&i1).expected();
    // Ne change rien.
    assert_eq!(m, memory_before);
    assert_eq!(c, after_i1);
    // Chaque nœud créé devient une suppression ; chaque valeur changée revient à son origine.
    let ops: Vec<(String, DataPath, OperationTemplate)> = without_keys(inverse.clone())
        .into_iter()
        .map(|x| (x.device, x.path, x.operation))
        .collect();
    let expected_ops: Vec<(String, DataPath, OperationTemplate)> = vec![
        ("r1".to_owned(), p(&ifc("e0")), Deletion),
        ("r1".to_owned(), p(&mtu("e0")), Deletion),
        ("r2".to_owned(), p(&target("B", "t")), Deletion),
        ("r2".to_owned(), p(&rd("B")), Merge),
        ("r2".to_owned(), p(&vrf("D")), Deletion),
        ("r2".to_owned(), p(&rd("D")), Deletion),
    ];
    assert_eq!(ops, expected_ops);
    assert_eq!(
        find(&inverse, "r2", &rd("B")).map(|x| x.value),
        Some(txt("1"))
    );
    // Appliquée aux configs, la vue inverse ramène à l'état d'avant I1 (I2 y est toujours).
    replay(&mut c, &inverse);
    assert_eq!(c, before_i1);
}

// exigence: NSO-SERVICE-REFCOUNT-04, NSO-SERVICE-REFCOUNT-07
#[test]
fn memory_back_pointers_and_counter() {
    let mut c = configs(vec![("r1", empty()), ("r2", empty())]);
    let mut m = ServiceMemory::new_value();
    let (i1, i2) = (id("v1"), id("v2"));
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r1", &rd("A"), Creation, txt("1")),
            effective("r1", &vrf("B"), Creation, None),
            effective("r1", "/t-equip:systeme/nom-hote", Merge, txt("r1")),
        ],
    );
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r1", &rd("A"), Creation, txt("1")),
        ],
    );
    // Nœud partagé : les deux instances ; nœud d'une seule instance : celle-là.
    assert_eq!(ptrs(&m, "r1", &vrf("A")), set_of(&[&i1, &i2]));
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(2));
    assert_eq!(ptrs(&m, "r1", &rd("A")), set_of(&[&i1, &i2]));
    assert_eq!(ptrs(&m, "r1", &vrf("B")), set_of(&[&i1]));
    assert_eq!(counter(&m, "r1", &vrf("B")), Some(1));
    // Nœud inconnu, équipement inconnu, équipement qui n'a pas ce nœud : ensemble vide et aucun compteur.
    assert!(ptrs(&m, "r1", &vrf("Z")).is_empty());
    assert_eq!(counter(&m, "r1", &vrf("Z")), None);
    assert!(ptrs(&m, "r9", &vrf("A")).is_empty());
    assert_eq!(counter(&m, "r9", &vrf("A")), None);
    assert!(ptrs(&m, "r2", &vrf("A")).is_empty());
    assert_eq!(counter(&m, "r2", &vrf("A")), None);
    // Un conteneur sans présence n'est jamais compté.
    assert_eq!(counter(&m, "r1", "/t-equip:systeme"), None);
    assert_eq!(counter(&m, "r1", "/t-equip:systeme/nom-hote"), Some(1));
}

// exigence: NSO-TEMPLATE-ORDRE-02
#[test]
fn memory_ordered_list_position_returned() {
    let base = || {
        configs(vec![(
            "r1",
            Cfg::new()
                .leaf(&format!("{}/action", rule(1)), "a")
                .leaf(&format!("{}/action", rule(2)), "b")
                .leaf(&format!("{}/action", rule(3)), "c")
                .end(),
        )])
    };
    let adjacent = |k: u32| {
        Step::new_value(
            Some("t-equip"),
            "regle",
            Predicate::Keys(vec![("seq".to_owned(), k.to_string())]),
        )
    };
    let initial = base();
    assert_eq!(order_rules(&initial, "r1"), ["1", "2", "3"]);

    // A. Une entrée neuve insérée en tête ; la position demandée figure dans `modifications`.
    let mut c = base();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![effective_pos("r1", &rule(9), Merge, PositionInsertion::First)],
    );
    assert_eq!(order_rules(&c, "r1"), ["9", "1", "2", "3"]);
    assert_eq!(
        find(&m.modifications(&i1).expected(), "r1", &rule(9))
            .map(|x| (x.operation, x.position)),
        Some((Creation, Some(PositionInsertion::First)))
    );
    // Un second service en tête passe devant le premier (comportement de NSO).
    let i2 = id("v2");
    rec(
        &mut m,
        &i2,
        &mut c,
        vec![effective_pos("r1", &rule(8), Merge, PositionInsertion::First)],
    );
    assert_eq!(order_rules(&c, "r1"), ["8", "9", "1", "2", "3"]);
    m.inverse(&i1, &mut c).expected();
    assert_eq!(order_rules(&c, "r1"), ["8", "1", "2", "3"]);
    m.inverse(&i2, &mut c).expected();
    assert_eq!(order_rules(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);

    // B. Une entrée préexistante déplacée en tête retrouve sa place.
    let mut c = base();
    let mut m = ServiceMemory::new_value();
    let i3 = id("v3");
    rec(
        &mut m,
        &i3,
        &mut c,
        vec![effective_pos("r1", &rule(3), Merge, PositionInsertion::First)],
    );
    assert_eq!(order_rules(&c, "r1"), ["3", "1", "2"]);
    let inverse = m.inverse_modifications(&i3).expected();
    assert!(
        find(&inverse, "r1", &rule(3))
            .and_then(|x| x.position)
            .is_some()
    );
    m.inverse(&i3, &mut c).expected();
    assert_eq!(order_rules(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);

    // C. `After` et `Before` une entrée désignée ; `Last`.
    let mut c = base();
    let mut m = ServiceMemory::new_value();
    let i4 = id("v4");
    rec(
        &mut m,
        &i4,
        &mut c,
        vec![
            effective_pos(
                "r1",
                &rule(9),
                Merge,
                PositionInsertion::After(adjacent(1)),
            ),
            effective_pos(
                "r1",
                &rule(8),
                Merge,
                PositionInsertion::Before(adjacent(3)),
            ),
            effective_pos("r1", &rule(7), Merge, PositionInsertion::Last),
            effective_pos("r1", &rule(1), Merge, PositionInsertion::Last),
        ],
    );
    assert_eq!(order_rules(&c, "r1"), ["9", "2", "8", "3", "7", "1"]);
    m.inverse(&i4, &mut c).expected();
    assert_eq!(order_rules(&c, "r1"), ["1", "2", "3"]);
    assert_eq!(c, initial);
}

// --- Erreurs ---

// exigence: BRIEF-TEST-1
#[test]
fn memory_inverse_unknown_instance() {
    let mut c = configs(vec![("r1", empty())]);
    let mut m = ServiceMemory::new_value();
    let (i1, i9) = (id("v1"), id("v9"));
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![effective("r1", &vrf("A"), Creation, None)],
    );
    let (c_avant, m_avant) = (c.clone(), m.clone());
    let r = m.inverse(&i9, &mut c);
    assert!(matches!(r, Err(ServiceError::InstanceUnknown { ref instance }) if *instance == i9));
    assert_eq!(c, c_avant);
    assert_eq!(m, m_avant);
    assert!(matches!(
        m.modifications(&i9),
        Err(ServiceError::InstanceUnknown { .. })
    ));
    assert!(matches!(
        m.inverse_modifications(&i9),
        Err(ServiceError::InstanceUnknown { .. })
    ));
    assert!(matches!(
        m.instance_bytes(&i9),
        Err(ServiceError::InstanceUnknown { .. })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_instance_already_recorded() {
    let mut c = configs(vec![("r1", empty())]);
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![effective("r1", &vrf("A"), Creation, None)],
    );
    let (c_avant, m_avant) = (c.clone(), m.clone());
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![
            effective("r1", &vrf("B"), Creation, None),
            effective("r1", &vrf("A"), Merge, None),
        ]),
    );
    assert!(
        matches!(r, Err(ServiceError::InstanceAlreadyExisting { ref instance }) if *instance == i1)
    );
    assert_eq!(c, c_avant);
    assert_eq!(m, m_avant);
    assert_eq!(counter(&m, "r1", &vrf("A")), Some(1));
    assert_eq!(counter(&m, "r1", &vrf("B")), None);
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-FASTMAP-02
#[test]
fn memory_record_strict_and_error_order() {
    let mut c = configs(vec![("r1", empty())]);
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    let (c0, m0) = (c.clone(), m.clone());

    // Équipement absent de `configs` : `AbsentDeviceSchema`, jamais une config créée.
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![effective("r9", &vrf("A"), Creation, None)]),
    );
    assert!(
        matches!(r, Err(ServiceError::AbsentDeviceSchema { ref device }) if device == "r9")
    );
    assert_eq!(c, c0);
    assert_eq!(m, m0);
    assert!(!c.contains_key("r9"));

    // Même quand un effet valide le précède : rien n'est appliqué (atomique).
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r9", &vrf("A"), Creation, None),
        ]),
    );
    assert!(matches!(
        r,
        Err(ServiceError::AbsentDeviceSchema { .. })
    ));
    assert_eq!(c, c0);
    assert_eq!(m, m0);

    // Chemin hors schéma, valeur refusée : `Data`, rien n'est appliqué.
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r1", "/t-equip:inexistant", Merge, txt("x")),
        ]),
    );
    assert!(matches!(r, Err(ServiceError::Data(_))));
    assert_eq!(c, c0);
    assert_eq!(m, m0);
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![
            effective("r1", &vrf("A"), Creation, None),
            effective("r1", &mtu("e0"), Merge, txt("pas un nombre")),
        ]),
    );
    assert!(matches!(r, Err(ServiceError::Data(_))));
    assert_eq!(c, c0);
    assert_eq!(m, m0);

    // L'équipement absent est signalé avant la donnée refusée qui le suit.
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![
            effective("r9", &vrf("A"), Creation, None),
            effective("r1", "/t-equip:inexistant", Merge, txt("x")),
        ]),
    );
    assert!(matches!(
        r,
        Err(ServiceError::AbsentDeviceSchema { .. })
    ));

    // `InstanceAlreadyExisting` passe avant les deux autres.
    rec(
        &mut m,
        &i1,
        &mut c,
        vec![effective("r1", &vrf("A"), Creation, None)],
    );
    let r = m.record(
        &i1,
        &mut c,
        &Effects::new(vec![effective("r9", &vrf("A"), Creation, None)]),
    );
    assert!(matches!(
        r,
        Err(ServiceError::InstanceAlreadyExisting { .. })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_debug_without_values() {
    let mut c = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    let effects = Effects::new(vec![
        effective("r1", &mtu("e0"), Merge, u16v(6789)),
        effective("r1", &desc("e0"), Merge, txt("motsecretxyz")),
    ]);
    m.record(&i1, &mut c, &effects).expected();
    let modifications = m.modifications(&i1).expected();
    let outputs = [
        format!("{m:?}"),
        format!("{modifications:?}"),
        format!("{effects:?}"),
        format!("{:?}", m.inverse_modifications(&i1).expected()),
    ];
    // Ni valeur de config, ni valeur d'origine dans les sorties de débogage.
    for s in &outputs {
        assert!(!s.contains("motsecretxyz"), "{s}");
        assert!(!s.contains("6789"), "{s}");
        assert!(!s.contains("1500"), "{s}");
    }
    assert!(outputs[1].contains("mtu"));
}

// --- Modifications nettes ---

// exigence: NSO-SERVICE-FASTMAP-04
#[test]
fn memory_net_changes_per_device() {
    let mut c = configs(vec![
        ("r1", empty()),
        ("r2", Cfg::new().leaf(&rd("A"), "1").end()),
        ("r3", Cfg::new().leaf(&mtu("e0"), "1500").end()),
    ]);
    let prior = c.clone();
    let mut m = ServiceMemory::new_value();
    let i1 = id("v1");
    let net = rec(
        &mut m,
        &i1,
        &mut c,
        vec![
            effective("r1", &ifc("e0"), Creation, None),
            effective("r1", &mtu("e0"), Creation, u16v(1500)),
            effective("r2", &rd("A"), Merge, txt("2")),
            // Même valeur que l'existante : aucun changement net sur r3.
            effective("r3", &mtu("e0"), Merge, u16v(1500)),
        ],
    );
    let touches: Vec<&String> = net.differences().keys().collect();
    assert_eq!(touches, vec!["r1", "r2"]);
    assert_eq!(
        net.differences().get("r1"),
        Some(&diff(&prior["r1"], &c["r1"]).expected())
    );
    assert_eq!(
        net.differences().get("r2"),
        Some(&diff(&prior["r2"], &c["r2"]).expected())
    );
    assert!(net.differences().get("r3").is_none());

    // L'inverse : mêmes équipements, différence inverse.
    let after = c.clone();
    let net_inv = m.inverse(&i1, &mut c).expected();
    let touches_inv: Vec<&String> = net_inv.differences().keys().collect();
    assert_eq!(touches_inv, vec!["r1", "r2"]);
    assert_eq!(
        net_inv.differences().get("r1"),
        Some(&diff(&after["r1"], &prior["r1"]).expected())
    );
    assert_eq!(
        net_inv.differences().get("r2"),
        Some(&diff(&after["r2"], &prior["r2"]).expected())
    );
}

// --- Octets ---

// exigence: BRIEF-TEST-1
#[test]
fn memory_round_trip_bytes() {
    let (m, c, i1, i2) = memory_example();
    let bytes = m.to_bytes();
    // En-tête : `NOSM` puis la version 1 en gros-boutiste.
    assert_eq!(&bytes[..4], b"NOSM");
    assert_eq!(&bytes[4..6], &[0u8, 1u8]);
    // Déterministe.
    assert_eq!(m.to_bytes(), bytes);
    assert_eq!(m.clone().to_bytes(), bytes);

    let reread_entry = ServiceMemory::from_bytes(&bytes).expected();
    assert_eq!(reread_entry, m);
    assert_eq!(reread_entry.to_bytes(), bytes);
    assert_eq!(reread_entry.instances(), vec![i1.clone(), i2.clone()]);
    assert_eq!(
        counter(&reread_entry, "r2", &vrf("A")),
        counter(&m, "r2", &vrf("A"))
    );
    assert_eq!(counter(&reread_entry, "r2", &vrf("A")), Some(2));
    assert_eq!(counter(&reread_entry, "r1", &mtu("e0")), Some(2));
    assert_eq!(ptrs(&reread_entry, "r2", &vrf("A")), set_of(&[&i1, &i2]));
    assert_eq!(
        reread_entry.modifications(&i1).expected(),
        m.modifications(&i1).expected()
    );
    assert_eq!(
        reread_entry.inverse_modifications(&i2).expected(),
        m.inverse_modifications(&i2).expected()
    );

    // La mémoire relue défait l'instance comme l'originale.
    let (mut c_a, mut c_b) = (c.clone(), c.clone());
    let (mut m_a, mut m_b) = (m.clone(), reread_entry);
    m_a.inverse(&i1, &mut c_a).expected();
    m_b.inverse(&i1, &mut c_b).expected();
    assert_eq!(c_a, c_b);
    assert_eq!(m_a, m_b);

    // Mémoire vide.
    let empty_bytes = ServiceMemory::new_value().to_bytes();
    assert_eq!(&empty_bytes[..4], b"NOSM");
    assert_eq!(
        ServiceMemory::from_bytes(&empty_bytes).expected(),
        ServiceMemory::new_value()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_bytes_independent_of_insertion_order() {
    let base = || {
        configs(vec![
            ("r1", empty()),
            ("r2", Cfg::new().leaf(&mtu("e0"), "1500").end()),
        ])
    };
    let e1 = || {
        vec![
            effective("r1", &ifc("e1"), Creation, None),
            effective("r1", &mtu("e1"), Creation, u16v(1400)),
            effective("r2", &vrf("A"), Creation, None),
        ]
    };
    let e2 = || {
        vec![
            effective("r1", &ifc("e2"), Creation, None),
            effective("r2", &vrf("A"), Creation, None),
            effective("r2", &mtu("e0"), Merge, u16v(9000)),
        ]
    };
    let (i1, i2) = (id("v1"), id("v2"));
    let (mut c_a, mut m_a) = (base(), ServiceMemory::new_value());
    rec(&mut m_a, &i1, &mut c_a, e1());
    rec(&mut m_a, &i2, &mut c_a, e2());
    let (mut c_b, mut m_b) = (base(), ServiceMemory::new_value());
    rec(&mut m_b, &i2, &mut c_b, e2());
    rec(&mut m_b, &i1, &mut c_b, e1());
    // Les valeurs écrites sur un même nœud diffèrent ici (mtu de r2 : seule I2 y touche, VRF A :
    // mêmes effets) : les configs et les mémoires sont les mêmes quel que soit l'ordre.
    assert_eq!(c_a, c_b);
    assert_eq!(m_a, m_b);
    assert_eq!(m_a.to_bytes(), m_b.to_bytes());
    assert_eq!(
        m_a.instance_bytes(&i1).expected(),
        m_b.instance_bytes(&i1).expected()
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_corrupted_bytes() {
    let (m, _, i1, _) = memory_example();
    let bytes = m.to_bytes();
    // Vides et tronqués : toute troncature d'octets valides est détectée.
    assert!(corrupted_entry(&ServiceMemory::from_bytes(&[])));
    assert!(
        (0..bytes.len()).all(|n| corrupted_entry(&ServiceMemory::from_bytes(&bytes[..n]))),
        "une troncature a été acceptée"
    );
    // Sans l'en-tête `NOSM`.
    let mut bad = bytes.clone();
    bad[0] = b'X';
    assert!(corrupted_entry(&ServiceMemory::from_bytes(&bad)));
    assert!(corrupted_entry(&ServiceMemory::from_bytes(b"NOSM")));
    assert!(corrupted_entry(&ServiceMemory::from_bytes(b"pas un format")));
    // Les octets d'une annexe d'instance ne sont pas ceux d'une mémoire entière.
    let annex = m.instance_bytes(&i1).expected();
    assert!(corrupted_entry(&ServiceMemory::from_bytes(&annex)));
    // Version 0.
    assert!(corrupted_entry(&ServiceMemory::from_bytes(
        &bytes_with_version(&bytes, 0)
    )));
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_bytes_unknown_version() {
    let (m, _, _, _) = memory_example();
    let bytes = m.to_bytes();
    // La version est aux octets 4 et 5, gros-boutiste, et la raison la cite.
    for version in [2u16, 4242, u16::MAX] {
        let r = ServiceMemory::from_bytes(&bytes_with_version(&bytes, version));
        assert!(
            matches!(r, Err(ServiceError::CorruptedMemory { ref reason }) if reason.contains(&version.to_string())),
            "version {version} : {r:?}"
        );
    }
    // Et la version courante, elle, est lue.
    assert_eq!(
        ServiceMemory::from_bytes(&bytes_with_version(&bytes, 1)).expected(),
        m
    );
}

// --- Annexes par instance (contrat WP302 §4.5, décision B1) ---

// exigence: BRIEF-TEST-1, NSO-SERVICE-REFCOUNT-07
#[test]
fn memory_annexes_per_instance() {
    let (mut m, mut c, i1, i2) = memory_example();
    let annex_i1 = m.instance_bytes(&i1).expected();
    // En-tête `NOSI` + version 1 ; déterministe.
    assert_eq!(&annex_i1[..4], b"NOSI");
    assert_eq!(&annex_i1[4..6], &[0u8, 1u8]);
    assert_eq!(m.instance_bytes(&i1).expected(), annex_i1);
    assert_ne!(m.instance_bytes(&i2).expected(), annex_i1);

    // Toute la mémoire se reconstruit à partir des annexes de toutes les instances.
    let annexes: Vec<(IdInstance, Vec<u8>)> = m
        .instances()
        .into_iter()
        .map(|i| {
            let o = m.instance_bytes(&i).expected();
            (i, o)
        })
        .collect();
    assert_eq!(annexes.len(), 2);
    assert_eq!(ServiceMemory::since_annexes(&annexes).expected(), m);
    assert_eq!(
        ServiceMemory::since_annexes(&[]).expected(),
        ServiceMemory::new_value()
    );

    // Chaque annexe est autonome : une autre instance qui arrive ou qui part ne la réécrit pas.
    let i3 = id("v3");
    rec(
        &mut m,
        &i3,
        &mut c,
        vec![
            effective("r2", &vrf("A"), Merge, None),
            effective("r2", &rd("A"), Merge, txt("65000:1")),
            effective("r1", &mtu("e0"), Merge, u16v(1400)),
        ],
    );
    assert_eq!(m.instance_bytes(&i1).expected(), annex_i1);
    let annex_i2 = m.instance_bytes(&i2).expected();
    m.inverse(&i1, &mut c).expected();
    assert_eq!(m.instance_bytes(&i2).expected(), annex_i2);
}

// exigence: BRIEF-TEST-1, NSO-SERVICE-REFCOUNT-03, NSO-SERVICE-FASTMAP-02
#[test]
fn memory_from_annexes_after_inverse() {
    let (mut m, mut c, i1, i2) = memory_example();
    let base = configs(vec![
        ("r1", Cfg::new().leaf(&mtu("e0"), "1500").end()),
        ("r2", empty()),
    ]);
    // Le nœud partagé est retiré de la première instance ; l'annexe de l'autre porte déjà l'origine.
    m.inverse(&i1, &mut c).expected();
    let annexes = vec![(i2.clone(), m.instance_bytes(&i2).expected())];
    let mut reread_entry = ServiceMemory::since_annexes(&annexes).expected();
    assert_eq!(reread_entry, m);
    assert_eq!(counter(&reread_entry, "r2", &vrf("A")), Some(1));
    assert_eq!(ptrs(&reread_entry, "r2", &vrf("B")), set_of(&[&i2]));
    assert_eq!(
        reread_entry.modifications(&i2).expected(),
        m.modifications(&i2).expected()
    );
    // La mémoire reconstruite défait l'instance comme l'originale : les configs redeviennent celles d'avant.
    let mut c_reread = c.clone();
    reread_entry.inverse(&i2, &mut c_reread).expected();
    m.inverse(&i2, &mut c).expected();
    assert_eq!(c_reread, c);
    assert_eq!(c, base);
    assert_eq!(reread_entry, ServiceMemory::new_value());
}

// exigence: BRIEF-TEST-1
#[test]
fn memory_from_annexes_refused_inconsistencies() {
    let (m, _, i1, i2) = memory_example();
    let a1 = m.instance_bytes(&i1).expected();
    let a2 = m.instance_bytes(&i2).expected();

    // Une clé qui n'est pas l'instance de l'annexe.
    let r = ServiceMemory::since_annexes(&[(i2.clone(), a1.clone())]);
    assert!(corrupted_entry(&r), "{r:?}");
    let r = ServiceMemory::since_annexes(&[(i1.clone(), a1.clone()), (i2.clone(), a1.clone())]);
    assert!(corrupted_entry(&r), "{r:?}");

    // Annexes contradictoires : le même nœud est dit préexistant par l'une, créé par l'autre.
    let mut c_pre = configs(vec![(
        "r1",
        Cfg::new().leaf(&mtu("e0"), "1500").end(),
    )]);
    let mut m_pre = ServiceMemory::new_value();
    rec(
        &mut m_pre,
        &i1,
        &mut c_pre,
        vec![effective("r1", &mtu("e0"), Merge, u16v(9000))],
    );
    let mut c_new = configs(vec![("r1", empty())]);
    let mut m_new = ServiceMemory::new_value();
    rec(
        &mut m_new,
        &i2,
        &mut c_new,
        vec![effective("r1", &mtu("e0"), Merge, u16v(9000))],
    );
    let contradictories = vec![
        (i1.clone(), m_pre.instance_bytes(&i1).expected()),
        (i2.clone(), m_new.instance_bytes(&i2).expected()),
    ];
    let r = ServiceMemory::since_annexes(&contradictories);
    assert!(corrupted_entry(&r), "{r:?}");

    // En-tête absent ou inconnu : `NOSM` n'est pas `NOSI`.
    let mut bad = a1.clone();
    bad[0] = b'X';
    assert!(corrupted_entry(&ServiceMemory::since_annexes(&[(
        i1.clone(),
        bad
    )])));
    let r = ServiceMemory::since_annexes(&[(i1.clone(), m.to_bytes())]);
    assert!(corrupted_entry(&r), "{r:?}");

    // Version 0 et version plus grande que celle connue (citée dans la raison).
    assert!(corrupted_entry(&ServiceMemory::since_annexes(&[(
        i1.clone(),
        bytes_with_version(&a1, 0)
    )])));
    let r = ServiceMemory::since_annexes(&[(i1.clone(), bytes_with_version(&a1, 4242))]);
    assert!(
        matches!(r, Err(ServiceError::CorruptedMemory { ref reason }) if reason.contains("4242")),
        "{r:?}"
    );

    // Troncature : toute annexe coupée est refusée, y compris l'annexe vide.
    assert!(
        (0..a2.len()).all(|n| corrupted_entry(&ServiceMemory::since_annexes(&[(
            i2.clone(),
            a2[..n].to_vec()
        )]))),
        "une annexe tronquée a été acceptée"
    );
}
