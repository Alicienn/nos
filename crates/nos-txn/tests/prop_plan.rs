//! Propriétés (`proptest`) du calcul du plan (WP123T, contrat WP106).
//!
//! Configs A et B tirées sur le module de test `t-plan` / `t-plan-aug` (inventé, écrit ci-dessous) :
//! 0 à 20 interfaces, 0 à 5 règles `ordered-by user`, valeurs dans de petits ensembles pour que A et B
//! se recoupent. Réglages : `{candidate with lock, running with lock, running without lock}`
//! × `{delete, remove}` × `defaults_mode` `{Reduce, Explicit}` (la cible `candidate` sans verrou est
//! refusée, elle a son test dans `plan.rs`). Aucun fichier `proptest-regressions/` : un cas de
//! régression trouvé devient un test ordinaire.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_connect::netconf_client::Capabilities;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Predicate};
use nos_data::codec_xml::{
    DecodingOptions, EncodingOptions, decoder_edition_xml, encoder_edition_xml,
};
use nos_data::defaults::{DefaultMode, explicit_form, reduced_form};
use nos_data::diff::diff;
use nos_data::merge::{NodeEdition, apply_edition};
use nos_devices::drifts::compare;
use nos_store::engine::{ConfigStored, DeviceId, CommitNumber};
use nos_txn::plan::{Plan, compute_plan};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const T_PLAN: &str = r#"
module t-plan {
  yang-version 1.1; namespace "urn:nos:test:plan"; prefix tp;
  container systeme { leaf nom { type string; } }
  list interface {
    key nom;
    leaf description { type string { length "0..80"; } }
    leaf nom { type string; }
    leaf mtu { type uint16 { range "68..9000"; } default 1500; }
    leaf actif { type boolean; }
    leaf-list etiquette { type string; }
  }
  list regle {
    key id; ordered-by user;
    leaf id { type uint32; }
    leaf action { type string; }
  }
}
"#;

const T_PLAN_AUG: &str = r#"
module t-plan-aug {
  yang-version 1.1; namespace "urn:nos:test:plan-aug"; prefix tpa;
  import t-plan { prefix tp; }
  augment "/tp:interface" { leaf couleur { type string; } }
}
"#;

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
            .add_module_text(T_PLAN, FormatSource::Yang)
            .expected()
            .add_module_text(T_PLAN_AUG, FormatSource::Yang)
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

fn failure<E: Debug>(e: E) -> TestCaseError {
    TestCaseError::fail(format!("{e:?}"))
}

// --- Générateur ---

#[derive(Debug, Clone)]
struct SpecIf {
    description: Option<u8>,
    mtu: Option<u8>,
    active: Option<bool>,
    labels: BTreeSet<u8>,
    color: Option<u8>,
}

#[derive(Debug, Clone)]
struct Spec {
    system: Option<u8>,
    interfaces: BTreeMap<u8, SpecIf>,
    rules: Vec<u32>,
}

#[derive(Debug, Clone)]
struct Case {
    a: Spec,
    /// `None` : B = A.
    b: Option<Spec>,
    /// 0 : candidate avec verrou ; 1 : running avec verrou ; 2 : running sans verrou.
    target: u8,
    remove: bool,
    explicit: bool,
}

fn spec_if() -> impl Strategy<Value = SpecIf> {
    (
        prop::option::of(0u8..3),
        prop::option::of(0u8..4),
        prop::option::of(any::<bool>()),
        prop::collection::btree_set(0u8..4, 0..=3),
        prop::option::of(0u8..3),
    )
        .prop_map(|(description, mtu, active, labels, color)| SpecIf {
            description,
            mtu,
            active,
            labels,
            color,
        })
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        prop::option::of(0u8..3),
        prop::collection::btree_map(0u8..24, spec_if(), 0..=20),
        prop::collection::vec(1u32..8, 0..=5),
    )
        .prop_map(|(system, interfaces, rules)| {
            let mut views = BTreeSet::new();
            let rules = rules.into_iter().filter(|k| views.insert(*k)).collect();
            Spec {
                system,
                interfaces,
                rules,
            }
        })
}

fn case() -> impl Strategy<Value = Case> {
    (
        spec(),
        prop::option::of(spec()),
        0u8..3,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(a, b, target, remove, explicit)| Case {
            a,
            b,
            target,
            remove,
            explicit,
        })
}

const MTUS: [&str; 4] = ["68", "1400", "1500", "9000"];

fn text(a: &mut DataTree, path: &str, t: &str) {
    a.define_text(&p(path), t).expected();
}

fn build(s: &Spec) -> DataTree {
    let mut a = DataTree::new(ctx());
    if let Some(n) = s.system {
        text(&mut a, "/t-plan:systeme/nom", &format!("s{n}"));
    }
    for (k, f) in &s.interfaces {
        let i = format!("/t-plan:interface[nom='if{k:02}']");
        a.create(&p(&i)).expected();
        if let Some(d) = f.description {
            text(&mut a, &format!("{i}/description"), &format!("d{d}"));
        }
        if let Some(m) = f.mtu {
            text(&mut a, &format!("{i}/mtu"), MTUS[m as usize]);
        }
        if let Some(x) = f.active {
            text(
                &mut a,
                &format!("{i}/actif"),
                if x { "true" } else { "false" },
            );
        }
        for e in &f.labels {
            let v = format!("e{e}");
            text(&mut a, &format!("{i}/etiquette[.='{v}']"), &v);
        }
        if let Some(c) = f.color {
            text(&mut a, &format!("{i}/t-plan-aug:couleur"), &format!("c{c}"));
        }
    }
    for k in &s.rules {
        a.create(&p(&format!("/t-plan:regle[id='{k}']"))).expected();
    }
    a
}

fn settings(c: &Case) -> EffectiveSettings {
    let (target, lock) = match c.target {
        0 => ("candidate", true),
        1 => ("running", true),
        _ => ("running", false),
    };
    let yaml = format!(
        r#"name: t-profil
brand: exemple
model: banc
family: test
support_level: communautaire
recognition:
  - "urn:ietf:params:netconf:base:*"
modules:
  departure: ["t-plan"]
target_datastore: {target}
acquire_lock: {lock}
validate_before_commit: true
deletion: {}
default_operation: merge
defaults_mode: {}
read_filters:
  - '<systeme xmlns="urn:nos:test:plan"/>'
"#,
        if c.remove { "remove" } else { "delete" },
        if c.explicit { "explicit" } else { "trim" },
    );
    let uris: Vec<String> = [
        "urn:ietf:params:netconf:base:1.0",
        "urn:ietf:params:netconf:base:1.1",
        "urn:ietf:params:netconf:capability:candidate:1.0",
        "urn:ietf:params:netconf:capability:validate:1.1",
        "urn:ietf:params:netconf:capability:writable-running:1.0",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let caps = Capabilities::from_uris(&uris).expected();
    DeviceProfile::from_yaml(&yaml)
        .expected()
        .effective_settings(&caps)
        .expected()
}

fn form(a: &DataTree, mode: DefaultMode) -> DataTree {
    match mode {
        DefaultMode::Explicit => explicit_form(a),
        _ => reduced_form(a),
    }
}

fn stored(a: &DataTree) -> ConfigStored {
    ConfigStored {
        tree: a.clone(),
        version: CommitNumber(12),
        fingerprint_schema: a.fingerprint_schema(),
    }
}

fn compute(
    a: &DataTree,
    b: &DataTree,
    r: &EffectiveSettings,
) -> Result<Plan, TestCaseError> {
    let id = DeviceId::new("r1").map_err(failure)?;
    compute_plan(&id, &stored(a), b, r).map_err(failure)
}

fn apply(a: &DataTree, plan: &Plan) -> Result<DataTree, TestCaseError> {
    let edition =
        decoder_edition_xml(&ctx(), &plan.load, &DecodingOptions::default()).map_err(failure)?;
    let mut outcome = a.clone();
    apply_edition(&mut outcome, &edition, plan.default_operation).map_err(failure)?;
    Ok(outcome)
}

fn trees(c: &Case) -> (DataTree, DataTree) {
    let a = build(&c.a);
    let b = match &c.b {
        Some(s) => build(s),
        None => a.clone(),
    };
    (a, b)
}

/// Vérifie la minimalité sur les nœuds de l'édition (récursif).
fn minimal(
    nodes: &[NodeEdition],
    na: &DataTree,
    count: &DataTree,
) -> Result<(), TestCaseError> {
    for n in nodes {
        if let Some(v) = &n.value {
            let is_key = match (n.path.parent(), n.path.last_step()) {
                (Some(parent), Some(step)) => match parent.last_step().map(|e| &e.predicate) {
                    Some(Predicate::Keys(keys)) => keys.iter().any(|(name, _)| *name == step.name),
                    _ => false,
                },
                _ => false,
            };
            if !is_key {
                let va = na.obtain(&n.path).and_then(|x| x.value().cloned());
                let vb = count.obtain(&n.path).and_then(|x| x.value().cloned());
                prop_assert!(va != vb, "feuille inchangée envoyée : {} = {v:?}", n.path);
            }
        }
        minimal(&n.children, na, count)?;
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, max_shrink_iters: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_applique_donne_la_cible(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let plan = compute(&a, &b, &r)?;
        let outcome = apply(&a, &plan)?;
        let mode = plan.defaults_mode;
        // À la normalisation du mode près : `compare` est vide.
        let drift = compare(&outcome, &b, mode).map_err(failure)?;
        prop_assert!(drift.is_empty());
        prop_assert_eq!(form(&outcome, mode), form(&b, mode));
        // Exactement B quand A et B sont déjà normalisés.
        if form(&a, mode) == a && form(&b, mode) == b {
            prop_assert_eq!(outcome, b);
        }
    }

    // exigence: NSO-TXN-DRYRUN-01, BRIEF-TEST-2
    #[test]
    fn prop_plan_vide_si_et_seulement_si_egal(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let plan = compute(&a, &b, &r)?;
        let drift = compare(&a, &b, plan.defaults_mode).map_err(failure)?;
        prop_assert_eq!(plan.steps.is_empty(), drift.is_empty());
        prop_assert_eq!(plan.load.is_empty(), plan.steps.is_empty());
        prop_assert_eq!(plan.is_empty(), plan.steps.is_empty());
        if c.b.is_none() {
            prop_assert!(plan.steps.is_empty());
        }
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_deterministe(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let p1 = compute(&a, &b, &r)?;
        let p2 = compute(&a, &b, &r)?;
        prop_assert_eq!(&p1.load, &p2.load);
        prop_assert_eq!(&p1.steps, &p2.steps);
        prop_assert_eq!(p1.fingerprint, p2.fingerprint);
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_minimal(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let plan = compute(&a, &b, &r)?;
        let mode = plan.defaults_mode;
        let edition = decoder_edition_xml(&ctx(), &plan.load, &DecodingOptions::default()).map_err(failure)?;
        let (na, count) = (form(&a, mode), form(&b, mode));
        minimal(&edition.roots, &na, &count)?;
        // Et rien n'est envoyé quand les formes normalisées sont égales.
        let d = diff(&na, &count).map_err(failure)?;
        prop_assert_eq!(edition.roots.is_empty(), d.is_empty());
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_aller_retour(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let aller = compute(&a, &b, &r)?;
        let returned = compute(&b, &a, &r)?;
        let middle = apply(&a, &aller)?;
        let end = apply(&middle, &returned)?;
        let mode = aller.defaults_mode;
        prop_assert_eq!(form(&end, mode), form(&a, mode));
    }

    // exigence: RFC6241-7.2-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_plan_document_decodable(c in case()) {
        let (a, b) = trees(&c);
        let r = settings(&c);
        let plan = compute(&a, &b, &r)?;
        prop_assert!(std::str::from_utf8(&plan.load).is_ok());
        let edition = decoder_edition_xml(&ctx(), &plan.load, &DecodingOptions::default()).map_err(failure)?;
        prop_assert_eq!(&edition, &plan.revision_sent);
        let encoded = encoder_edition_xml(&edition, &EncodingOptions::default()).map_err(failure)?;
        prop_assert_eq!(encoded.as_bytes(), plan.load.as_slice());
    }
}
