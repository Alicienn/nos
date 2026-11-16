//! Propriétés (`proptest`) de la mémoire de service (WP315T, contrat WP302 §4 et invariants M1 à M5).
//!
//! Modèle d'équipement `t-device_ref` inventé (écrit ci-dessous). 1 à 4 équipements, 1 à 5 instances, 0 à
//! 20 effets par instance. Vocabulaire des effets : `Merge`, `Creation`, `WithoutCreation` sur des
//! entrées, feuilles et conteneur de présence ; `Deletion` d'une entrée ou d'une feuille (seulement
//! quand la propriété le permet) ; insertion `First` / `Last` dans la liste ordonnée `rule`.
//! Chaque instance ne touche une « région » (une entrée de liste d'un équipement) que par un seul
//! élément : le contrat ne fixe pas l'inverse de plusieurs opérations de suppression ou de
//! remplacement qui se recouvrent, ni `Replacement` d'un conteneur ou d'une entrée : ils sont exclus
//! ici. Aucun fichier `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_data::value::DataValue;
use nos_services::memory::{DevicesState, IdInstance, ServiceMemory, NetModifications};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::{DeviceEffect, Effects, PositionInsertion};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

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
  list regle {
    key seq; ordered-by user;
    leaf seq { type uint32; }
    leaf action { type string; }
  }
}
"#;

const MTUS: [u16; 3] = [1400, 1500, 9000];
const DESCS: [&str; 3] = ["x", "y", "z"];
const GROUPS: [&str; 4] = ["a", "b", "c", "d"];
const ACTIONS: [&str; 2] = ["a", "b"];

// --- Aides (aucune assertion : elles sont dans les propriétés) ---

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

fn failure<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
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

fn ifc(key: u8) -> String {
    format!("/t-equip:interface[nom='e{key}']")
}

fn rule(seq: u8) -> String {
    format!("/t-equip:regle[seq='{seq}']")
}

fn id(i: usize) -> IdInstance {
    IdInstance::from_path(&p(&format!("/l3vpn:vpn[name='v{i}']")))
}

fn dev_name(i: usize) -> String {
    format!("r{}", i + 1)
}

// --- Générateurs ---

#[derive(Debug, Clone)]
struct SpecIf {
    mtu: Option<u8>,
    desc: Option<u8>,
    groups: Vec<u8>,
    threshold: Option<u8>,
}

#[derive(Debug, Clone)]
struct SpecBase {
    interfaces: BTreeMap<u8, SpecIf>,
    rules: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
enum OpSpec {
    Merge,
    Creation,
    Without,
}

impl OpSpec {
    fn op(self) -> OperationTemplate {
        match self {
            OpSpec::Merge => OperationTemplate::Merge,
            OpSpec::Creation => OperationTemplate::Creation,
            OpSpec::Without => OperationTemplate::WithoutCreation,
        }
    }
}

#[derive(Debug, Clone)]
enum ItemSpec {
    Writes {
        eq: usize,
        key: u8,
        entry: Option<OpSpec>,
        mtu: Option<(OpSpec, u8)>,
        desc: Option<(OpSpec, u8)>,
        monitoring: Option<OpSpec>,
        threshold: Option<(OpSpec, u8)>,
    },
    DeleteEntry {
        eq: usize,
        key: u8,
    },
    DeleteLeaf {
        eq: usize,
        key: u8,
        mtu: bool,
    },
    Rule {
        eq: usize,
        seq: u8,
        op: OpSpec,
        pos: u8,
        action: Option<u8>,
    },
}

impl ItemSpec {
    fn is_deletion(&self) -> bool {
        matches!(
            self,
            ItemSpec::DeleteEntry { .. } | ItemSpec::DeleteLeaf { .. }
        )
    }

    /// La région touchée : (équipement, famille, clé).
    fn region(&self, neq: usize) -> (usize, u8, u8) {
        match self {
            ItemSpec::Writes { eq, key, .. }
            | ItemSpec::DeleteEntry { eq, key }
            | ItemSpec::DeleteLeaf { eq, key, .. } => (eq % neq, 0, *key),
            ItemSpec::Rule { eq, seq, .. } => (eq % neq, 1, *seq),
        }
    }
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        prop::option::of(0u8..3),
        prop::option::of(0u8..3),
        prop::sample::subsequence(vec![0u8, 1, 2, 3], 0..=3).prop_shuffle(),
        prop::option::of(0u8..3),
    )
        .prop_map(|(mtu, desc, groups, threshold)| SpecIf {
            mtu,
            desc,
            groups,
            threshold,
        })
}

fn spec_base() -> impl Strategy<Value = SpecBase> {
    (
        prop::collection::btree_map(0u8..3, spec_if(), 0..=3),
        prop::sample::subsequence(vec![1u8, 2, 3, 4], 0..=4).prop_shuffle(),
    )
        .prop_map(|(interfaces, rules)| SpecBase { interfaces, rules })
}

fn bases() -> impl Strategy<Value = Vec<SpecBase>> {
    prop::collection::vec(spec_base(), 1..=4)
}

fn op_spec() -> impl Strategy<Value = OpSpec> {
    prop_oneof![
        3 => Just(OpSpec::Merge),
        2 => Just(OpSpec::Creation),
        1 => Just(OpSpec::Without),
    ]
}

fn item(del: bool) -> BoxedStrategy<ItemSpec> {
    let writes = (
        0usize..4,
        0u8..3,
        prop::option::of(op_spec()),
        prop::option::of((op_spec(), 0u8..3)),
        prop::option::of((op_spec(), 0u8..3)),
        prop::option::of(op_spec()),
        prop::option::of((op_spec(), 0u8..3)),
    )
        .prop_map(
            |(eq, key, entry, mtu, desc, monitoring, threshold)| ItemSpec::Writes {
                eq,
                key,
                entry,
                mtu,
                desc,
                monitoring,
                threshold,
            },
        );
    let rules = (
        0usize..4,
        1u8..=7,
        op_spec(),
        0u8..3,
        prop::option::of(0u8..2),
    )
        .prop_map(|(eq, seq, op, pos, action)| ItemSpec::Rule {
            eq,
            seq,
            op,
            pos,
            action,
        });
    if del {
        let delete_entry =
            (0usize..4, 0u8..3).prop_map(|(eq, key)| ItemSpec::DeleteEntry { eq, key });
        let delete_leaf = (0usize..4, 0u8..3, any::<bool>())
            .prop_map(|(eq, key, mtu)| ItemSpec::DeleteLeaf { eq, key, mtu });
        prop_oneof![
            6 => writes,
            3 => rules,
            2 => delete_entry,
            1 => delete_leaf,
        ]
        .boxed()
    } else {
        prop_oneof![
            6 => writes,
            3 => rules,
        ]
        .boxed()
    }
}

fn items(del: bool) -> impl Strategy<Value = Vec<ItemSpec>> {
    prop::collection::vec(item(del), 0..=7)
}

fn keys_order() -> impl Strategy<Value = Vec<u32>> {
    prop::collection::vec(any::<u32>(), 5)
}

/// Permutation de `0..n` déduite des clés.
fn permutation(keys: &[u32], n: usize) -> Vec<usize> {
    let mut v: Vec<usize> = (0..n).collect();
    v.sort_by_key(|i| (keys.get(*i).copied().unwrap_or(0), *i));
    v
}

// --- Construction des configs et des effets ---

fn config_of(spec: &SpecBase) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (key, i) in &spec.interfaces {
        a.create(&p(&ifc(*key))).expected();
        if let Some(m) = i.mtu {
            let t = MTUS[usize::from(m)].to_string();
            a.define_text(&p(&format!("{}/mtu", ifc(*key))), &t)
                .expected();
        }
        if let Some(d) = i.desc {
            a.define_text(
                &p(&format!("{}/description", ifc(*key))),
                DESCS[usize::from(d)],
            )
            .expected();
        }
        for g in &i.groups {
            let g = GROUPS[usize::from(*g)];
            a.define_text(&p(&format!("{}/groupes[.='{g}']", ifc(*key))), g)
                .expected();
        }
        if let Some(s) = i.threshold {
            let t = (u32::from(s) + 1).to_string();
            a.define_text(&p(&format!("{}/surveillance/seuil", ifc(*key))), &t)
                .expected();
        }
    }
    for seq in &spec.rules {
        a.create(&p(&rule(*seq))).expected();
    }
    a
}

fn state(bases: &[SpecBase]) -> DevicesState {
    bases
        .iter()
        .enumerate()
        .map(|(i, b)| (dev_name(i), config_of(b)))
        .collect()
}

fn effect(
    eq: &str,
    path: &str,
    op: OperationTemplate,
    value: Option<DataValue>,
    insertion: Option<PositionInsertion>,
) -> DeviceEffect {
    DeviceEffect {
        device: eq.to_owned(),
        path: p(path),
        operation: op,
        value,
        insertion,
    }
}

fn effects_item(it: &ItemSpec, neq: usize) -> Vec<DeviceEffect> {
    let mut output = Vec::new();
    match it {
        ItemSpec::Writes {
            eq,
            key,
            entry,
            mtu,
            desc,
            monitoring,
            threshold,
        } => {
            let e = dev_name(eq % neq);
            let base = ifc(*key);
            if let Some(op) = entry {
                output.push(effect(&e, &base, op.op(), None, None));
            }
            if let Some((op, v)) = mtu {
                let val = DataValue::Uint16(MTUS[usize::from(*v)]);
                output.push(effect(&e, &format!("{base}/mtu"), op.op(), Some(val), None));
            }
            if let Some((op, v)) = desc {
                let val = DataValue::Chain(DESCS[usize::from(*v)].to_owned());
                output.push(effect(
                    &e,
                    &format!("{base}/description"),
                    op.op(),
                    Some(val),
                    None,
                ));
            }
            if let Some(op) = monitoring {
                output.push(effect(
                    &e,
                    &format!("{base}/surveillance"),
                    op.op(),
                    None,
                    None,
                ));
            }
            if let Some((op, v)) = threshold {
                output.push(effect(
                    &e,
                    &format!("{base}/surveillance/seuil"),
                    op.op(),
                    Some(DataValue::Uint8(*v + 1)),
                    None,
                ));
            }
        }
        ItemSpec::DeleteEntry { eq, key } => {
            output.push(effect(
                &dev_name(eq % neq),
                &ifc(*key),
                OperationTemplate::Deletion,
                None,
                None,
            ));
        }
        ItemSpec::DeleteLeaf { eq, key, mtu } => {
            let leaf = if *mtu { "mtu" } else { "description" };
            output.push(effect(
                &dev_name(eq % neq),
                &format!("{}/{leaf}", ifc(*key)),
                OperationTemplate::Deletion,
                None,
                None,
            ));
        }
        ItemSpec::Rule {
            eq,
            seq,
            op,
            pos,
            action,
        } => {
            let e = dev_name(eq % neq);
            let insertion = match (op, pos) {
                (OpSpec::Without, _) | (_, 0) => None,
                (_, 1) => Some(PositionInsertion::First),
                _ => Some(PositionInsertion::Last),
            };
            output.push(effect(&e, &rule(*seq), op.op(), None, insertion));
            if let Some(a) = action {
                let val = DataValue::Chain(ACTIONS[usize::from(*a)].to_owned());
                output.push(effect(
                    &e,
                    &format!("{}/action", rule(*seq)),
                    op.op(),
                    Some(val),
                    None,
                ));
            }
        }
    }
    output
}

/// Effets d'une instance : une seule écriture par région, au plus 20 effets.
fn effects_instance(items: &[ItemSpec], neq: usize, del: bool) -> Effects {
    let mut seen_items = BTreeSet::new();
    let mut all = Vec::new();
    for it in items {
        if !del && it.is_deletion() {
            continue;
        }
        if !seen_items.insert(it.region(neq)) {
            continue;
        }
        all.extend(effects_item(it, neq));
    }
    all.truncate(20);
    Effects::new(all)
}

/// Ramène un élément à la région du profil `profile` : interface `e<profile>`, règle `5 + profile`
/// (une entrée absente de toute config de départ).
fn normalize(it: &ItemSpec, profile: usize) -> ItemSpec {
    let key = u8::try_from(profile).unwrap_or(0);
    let mut it = it.clone();
    match &mut it {
        ItemSpec::Writes { key: c, .. }
        | ItemSpec::DeleteEntry { key: c, .. }
        | ItemSpec::DeleteLeaf { key: c, .. } => *c = key,
        ItemSpec::Rule { seq, .. } => *seq = 5 + key,
    }
    it
}

/// Tous les nœuds comptés que les effets peuvent toucher (sans les feuilles clés).
fn universe(neq: usize) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in 0..neq {
        for key in 0u8..3 {
            for suffix in [
                "",
                "/mtu",
                "/description",
                "/surveillance",
                "/surveillance/seuil",
            ] {
                v.push((dev_name(e), format!("{}{suffix}", ifc(key))));
            }
        }
        for seq in 1u8..=7 {
            v.push((dev_name(e), rule(seq)));
            v.push((dev_name(e), format!("{}/action", rule(seq))));
        }
    }
    v
}

/// Écarts à l'invariant des compteurs (M2) ; `None` si tout va bien.
fn violation_counters(
    m: &ServiceMemory,
    base: &DevicesState,
    alive: &BTreeSet<IdInstance>,
) -> Option<String> {
    for (eq, path) in universe(base.len()) {
        let c = p(&path);
        let pointers = m.back_pointers(&eq, &c);
        let preexisted = base.get(&eq).and_then(|a| a.obtain(&c)).is_some();
        if !pointers.is_subset(alive) {
            return Some(format!(
                "{eq} {path} : pointeur vers une instance retirée"
            ));
        }
        let expected = pointers.len() + usize::from(preexisted);
        match m.counter(&eq, &c) {
            Some(n) if n >= 1 && n as usize == expected => {}
            Some(n) => {
                return Some(format!(
                    "{eq} {path} : compteur {n}, attendu {expected} ({} pointeurs, préexistant {preexisted})",
                    pointers.len()
                ));
            }
            None if pointers.is_empty() => {}
            None => {
                return Some(format!(
                    "{eq} {path} : pas de compteur malgré {} pointeurs",
                    pointers.len()
                ));
            }
        }
    }
    None
}

/// `true` si `net` est exactement `diff(prior, après)` pour les équipements qui ont changé.
fn net_conformant(
    prior: &DevicesState,
    after: &DevicesState,
    net: &NetModifications,
) -> Result<bool, TestCaseError> {
    let mut expected = BTreeMap::new();
    for (eq, a) in prior {
        let Some(b) = after.get(eq) else {
            return Ok(false);
        };
        let d = diff(a, b).map_err(failure)?;
        if !d.is_empty() {
            expected.insert(eq.clone(), d);
        }
    }
    let obtained = net.differences();
    Ok(obtained.len() == expected.len() && expected.iter().all(|(k, d)| obtained.get(k) == Some(d)))
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-SIG-1, NSO-SERVICE-FASTMAP-02
    #[test]
    fn prop_inverse_defait_exactement(base in bases(), elements in items(true)) {
        let mut configs = state(&base);
        let prior = configs.clone();
        let effects = effects_instance(&elements, base.len(), true);
        let i = id(0);
        let mut m = ServiceMemory::new_value();
        let _net = m.record(&i, &mut configs, &effects).map_err(failure)?;
        prop_assert!(m.contains(&i));
        m.inverse(&i, &mut configs).map_err(failure)?;
        prop_assert_eq!(&configs, &prior);
        prop_assert!(!m.contains(&i));
        prop_assert_eq!(&m, &ServiceMemory::new_value());
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-03
    #[test]
    fn prop_partage_inverses_ordre_indifferent(
        base in bases(),
        profiles in prop::collection::vec(items(false), 1..=3),
        choice in prop::collection::vec(0usize..3, 1..=5),
        keys in keys_order(),
    ) {
        let neq = base.len();
        let mut configs = state(&base);
        let prior = configs.clone();
        let mut m = ServiceMemory::new_value();
        let n = choice.len();
        // Chaque instance reprend les effets d'un profil : deux instances du même profil ont des
        // effets identiques, deux profils différents touchent des nœuds disjoints.
        for (k, c) in choice.iter().enumerate() {
            let profile = c % profiles.len();
            let elements: Vec<ItemSpec> =
                profiles[profile].iter().map(|it| normalize(it, profile)).collect();
            let effects = effects_instance(&elements, neq, false);
            m.record(&id(k), &mut configs, &effects).map_err(failure)?;
        }
        let order_a = permutation(&keys, n);
        let mut order_b = order_a.clone();
        order_b.reverse();
        let (mut c_a, mut m_a) = (configs.clone(), m.clone());
        for k in &order_a {
            m_a.inverse(&id(*k), &mut c_a).map_err(failure)?;
        }
        let (mut c_b, mut m_b) = (configs, m);
        for k in &order_b {
            m_b.inverse(&id(*k), &mut c_b).map_err(failure)?;
        }
        prop_assert_eq!(&c_a, &prior);
        prop_assert_eq!(&c_b, &prior);
        prop_assert_eq!(&m_a, &ServiceMemory::new_value());
        prop_assert_eq!(&m_b, &ServiceMemory::new_value());
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-04
    #[test]
    fn prop_invariance_compteurs_references(
        base in bases(),
        instances in prop::collection::vec(items(false), 1..=5),
        keys in keys_order(),
    ) {
        let neq = base.len();
        let mut configs = state(&base);
        let departure = configs.clone();
        let mut m = ServiceMemory::new_value();
        let mut alive = BTreeSet::new();
        prop_assert_eq!(violation_counters(&m, &departure, &alive), None);
        for (k, elements) in instances.iter().enumerate() {
            let effects = effects_instance(elements, neq, false);
            m.record(&id(k), &mut configs, &effects).map_err(failure)?;
            alive.insert(id(k));
            prop_assert_eq!(violation_counters(&m, &departure, &alive), None);
        }
        for k in permutation(&keys, instances.len()) {
            m.inverse(&id(k), &mut configs).map_err(failure)?;
            alive.remove(&id(k));
            prop_assert_eq!(violation_counters(&m, &departure, &alive), None);
        }
        prop_assert_eq!(&configs, &departure);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_serialisation_aller_retour(
        base in bases(),
        instances in prop::collection::vec(items(true), 0..=5),
        keys in keys_order(),
        del in any::<bool>(),
        nb_inverses in 0usize..=3,
    ) {
        let neq = base.len();
        let mut configs = state(&base);
        let mut m = ServiceMemory::new_value();
        for (k, elements) in instances.iter().enumerate() {
            let effects = effects_instance(elements, neq, del);
            m.record(&id(k), &mut configs, &effects).map_err(failure)?;
        }
        if !del {
            for k in permutation(&keys, instances.len()).into_iter().take(nb_inverses) {
                m.inverse(&id(k), &mut configs).map_err(failure)?;
            }
        }
        let bytes = m.to_bytes();
        prop_assert_eq!(&bytes[..4], b"NOSM");
        prop_assert_eq!(&bytes[4..6], &[0u8, 1u8]);
        prop_assert_eq!(&m.to_bytes(), &bytes);
        let reread_entry = ServiceMemory::from_bytes(&bytes).map_err(failure)?;
        prop_assert_eq!(&reread_entry, &m);
        prop_assert_eq!(&reread_entry.to_bytes(), &bytes);
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-FASTMAP-04
    #[test]
    fn prop_modifications_nettes_egales_diff(
        base in bases(),
        instances in prop::collection::vec(items(true), 1..=5),
        keys in keys_order(),
        del in any::<bool>(),
    ) {
        let neq = base.len();
        let mut configs = state(&base);
        let mut m = ServiceMemory::new_value();
        for (k, elements) in instances.iter().enumerate() {
            let prior = configs.clone();
            let effects = effects_instance(elements, neq, del);
            let net = m.record(&id(k), &mut configs, &effects).map_err(failure)?;
            prop_assert!(net_conformant(&prior, &configs, &net)?);
        }
        // L'inverse : toutes les instances sans suppression, ou l'instance seule.
        if !del || instances.len() == 1 {
            for k in permutation(&keys, instances.len()) {
                let prior = configs.clone();
                let net = m.inverse(&id(k), &mut configs).map_err(failure)?;
                prop_assert!(net_conformant(&prior, &configs, &net)?);
            }
        }
    }

    // exigence: BRIEF-TEST-2, NSO-SERVICE-REFCOUNT-07
    #[test]
    fn prop_annexes_aller_retour(
        base in bases(),
        instances in prop::collection::vec(items(false), 1..=5),
        keys in keys_order(),
        nb_inverses in 0usize..=3,
    ) {
        let neq = base.len();
        let mut configs = state(&base);
        let mut m = ServiceMemory::new_value();
        for (k, elements) in instances.iter().enumerate() {
            let effects = effects_instance(elements, neq, false);
            m.record(&id(k), &mut configs, &effects).map_err(failure)?;
        }
        let order = permutation(&keys, instances.len());
        for k in order.iter().take(nb_inverses) {
            m.inverse(&id(*k), &mut configs).map_err(failure)?;
        }
        let mut annexes = Vec::new();
        for i in m.instances() {
            let bytes = m.instance_bytes(&i).map_err(failure)?;
            prop_assert_eq!(&bytes[..4], b"NOSI");
            annexes.push((i, bytes));
        }
        let mut reread_entry = ServiceMemory::since_annexes(&annexes).map_err(failure)?;
        prop_assert_eq!(&reread_entry, &m);
        // La mémoire reconstruite défait les instances restantes comme l'originale.
        let (mut c_a, mut c_b) = (configs.clone(), configs);
        for k in order.iter().skip(nb_inverses) {
            m.inverse(&id(*k), &mut c_a).map_err(failure)?;
            reread_entry.inverse(&id(*k), &mut c_b).map_err(failure)?;
        }
        prop_assert_eq!(&c_a, &c_b);
        prop_assert_eq!(&reread_entry, &m);
    }
}
