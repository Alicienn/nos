//! Locked acceptance tests (WP319T): the service point registry of `nos-services`,
//! according to contract WP302 §8 (final version).
//!
//! The registry links a service point to **a single** implementation: a template alone (service
//! without code) or a Rust callback. The models and templates below are invented and written in
//! this file; only the names imposed by interoperability (root `config-template`, attribute
//! `servicepoint`, names `devices`, `device`, `name`, `config`) are kept. No fixture file.
//!
//! Points left free (the contract does not fix them, so the tests do not look at them): the text
//! of the error messages, the order in which two competing threads pass, the content of the `Debug` of
//! `Implementation` beyond its nature.

use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, OnceLock};

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_services::errors::{ServiceError, TemplateError};
use nos_services::servicepoint::{Implementation, ServiceCallback, ServicePointRegistry};
use nos_services::template::evaluation::{DeviceEffect, Effects, SchemasProvider, TemplateContext};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

/// Small data model to build a callback context (invented).
const T_EMPTY: &str = r#"
module t-vide {
  yang-version 1.1; namespace "urn:nos:test:vide"; prefix tv;
  container racine { leaf x { type string; } }
}
"#;

// --- Helpers (no assertion here: they are all in the tests) ---

trait Expected<T> {
    fn expected(self) -> T;
}

impl<T, E: Debug> Expected<T> for Result<T, E> {
    fn expected(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("expected result, got error {e:?}"),
        }
    }
}

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let c = ContextBuilder::new()
            .add_module_text(T_EMPTY, FormatSource::Yang)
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

/// Provider with no devices at all: the callbacks of these tests do not use it.
struct WithoutDevice;

impl SchemasProvider for WithoutDevice {
    fn schema(&self, _device: &str) -> Option<Arc<YangContext>> {
        None
    }

    fn profile(&self, _device: &str) -> Option<String> {
        None
    }

    fn devices(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Test callback: counts its calls and always returns the same effect, marked by `brand`.
struct TestCallback {
    calls: Arc<AtomicUsize>,
    brand: &'static str,
}

impl TestCallback {
    /// Callback ready to register, with its call counter.
    #[allow(clippy::new_ret_no_self)]
    fn new(brand: &'static str) -> (Arc<dyn ServiceCallback>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let callback: Arc<dyn ServiceCallback> = Arc::new(TestCallback {
            calls: calls.clone(),
            brand,
        });
        (callback, calls)
    }
}

impl ServiceCallback for TestCallback {
    fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(Effects::new(vec![effect(self.brand)]))
    }
}

fn effect(brand: &str) -> DeviceEffect {
    DeviceEffect {
        device: "r1".to_owned(),
        path: p("/t-equip:systeme/nom-hote"),
        operation: OperationTemplate::Merge,
        value: Some(DataValue::Chain(brand.to_owned())),
        insertion: None,
    }
}

/// Source of a minimal template; `attributes` is added to the root (` servicepoint="vpn-p1"`...).
fn source(attributes: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"{attributes}>
  <devices xmlns="urn:nos-test:tailf-ncs-minimal">
    <device>
      <name>r1</name>
      <config>
        <systeme xmlns="urn:nos:test:equip"><nom-hote>{{/nom}}</nom-hote></systeme>
      </config>
    </device>
  </devices>
</config-template>
"#
    )
}

fn template(name: &str, attributes: &str) -> Template {
    Template::parse(name, &source(attributes)).expected()
}

fn template_point(name: &str, point: &str) -> Template {
    template(name, &format!(r#" servicepoint="{point}""#))
}

/// The callback of an implementation, or `None` for a template alone.
fn callback_of(i: Implementation) -> Option<Arc<dyn ServiceCallback>> {
    match i {
        Implementation::Callback(r) => Some(r),
        Implementation::OnlyTemplate(_) => None,
    }
}

/// The template name of an implementation, or `None` for a callback.
fn template_name(i: &Implementation) -> Option<String> {
    match i {
        Implementation::OnlyTemplate(t) => Some(t.name().to_owned()),
        Implementation::Callback(_) => None,
    }
}

fn point_already(e: &ServiceError, expected: &str) -> bool {
    matches!(e, ServiceError::ServicePointAlreadyRecorded { point } if point == expected)
}

fn root_invalid(e: &ServiceError) -> bool {
    matches!(e, ServiceError::Template(t) if matches!(**t, TemplateError::InvalidRoot { .. }))
}

fn cbtype_unsupported(e: &ServiceError) -> bool {
    matches!(e, ServiceError::Template(t)
        if matches!(&**t, TemplateError::InstructionNotSupported { name, .. } if name == "cbtype"))
}

// --- Tests ---

// exigence: NSO-SERVICE-MODELE-08, NSO-SERVICE-MAPPING-03, NSO-TEMPLATE-STRUCTURE-07, NSO-TEMPLATE-STRUCTURE-06
#[test]
fn servicepoint_recording_template_only() {
    let registry = ServicePointRegistry::new();
    assert!(registry.points().is_empty());

    let point = registry
        .record_template(template_point("gabarits/vpn", "vpn-p1"))
        .expected();
    assert_eq!(point, "vpn-p1");

    let implementation = registry.obtain("vpn-p1").expected();
    assert_eq!(
        template_name(&implementation),
        Some("gabarits/vpn".to_owned())
    );
    assert!(matches!(implementation, Implementation::OnlyTemplate(_)));
    assert_eq!(registry.points(), vec!["vpn-p1".to_owned()]);
}

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-07
#[test]
fn servicepoint_callback_rust() {
    let registry = ServicePointRegistry::new();
    let (callback, calls) = TestCallback::new("done");
    registry
        .record("p", Implementation::Callback(callback))
        .expected();
    // Registering does not call it.
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let obtained = callback_of(registry.obtain("p").expected());
    assert!(
        obtained.is_some(),
        "a registered callback returns as callback"
    );
    let Some(obtained) = obtained else { return };

    let data = DataTree::new(ctx());
    let context = TemplateContext::new(&data, p("/t-vide:racine"), Arc::new(WithoutDevice));
    let effects = obtained.create(&context).expected();

    assert_eq!(calls.load(Ordering::SeqCst), 1, "invoked only once");
    assert_eq!(effects, Effects::new(vec![effect("done")]));
    assert_eq!(effects.effects().len(), 1);
    // By default a callback depends on "everything".
    assert_eq!(obtained.dependencies(), vec!["/".to_owned()]);
    assert_eq!(registry.points(), vec!["p".to_owned()]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_conflict_recording() {
    let registry = ServicePointRegistry::new();
    let (first, appels_premier) = TestCallback::new("premier");
    let (second, appels_second) = TestCallback::new("second");

    registry
        .record("p", Implementation::Callback(first))
        .expected();
    let denial = registry.record("p", Implementation::Callback(second));
    assert!(
        matches!(&denial, Err(e) if point_already(e, "p")),
        "PointServiceDejaEnregistre expected, got {denial:?}"
    );

    // The first one stays in place: it is the one that answers.
    let obtained = callback_of(registry.obtain("p").expected());
    assert!(obtained.is_some());
    let Some(obtained) = obtained else { return };
    let data = DataTree::new(ctx());
    let context = TemplateContext::new(&data, p("/t-vide:racine"), Arc::new(WithoutDevice));
    let effects = obtained.create(&context).expected();
    assert_eq!(effects, Effects::new(vec![effect("premier")]));
    assert_eq!(appels_premier.load(Ordering::SeqCst), 1);
    assert_eq!(appels_second.load(Ordering::SeqCst), 0);
    assert_eq!(registry.points(), vec!["p".to_owned()]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_conflict_between_template_and_callback() {
    // A template alone first, then a callback on the same point.
    let a = ServicePointRegistry::new();
    a.record_template(template_point("gabarits/vpn", "vpn-p1"))
        .expected();
    let (callback, _) = TestCallback::new("callback");
    let denial = a.record("vpn-p1", Implementation::Callback(callback));
    assert!(
        matches!(&denial, Err(e) if point_already(e, "vpn-p1")),
        "template puis callback : {denial:?}"
    );
    let remains = a.obtain("vpn-p1").expected();
    assert_eq!(template_name(&remains), Some("gabarits/vpn".to_owned()));

    // A callback first, then a template (by `record_template`).
    let b = ServicePointRegistry::new();
    let (callback, _) = TestCallback::new("callback");
    b.record("vpn-p1", Implementation::Callback(callback))
        .expected();
    let denial = b.record_template(template_point("gabarits/vpn", "vpn-p1"));
    assert!(
        matches!(&denial, Err(e) if point_already(e, "vpn-p1")),
        "callback puis template : {denial:?}"
    );
    assert!(matches!(
        b.obtain("vpn-p1").expected(),
        Implementation::Callback(_)
    ));

    // A callback first, then a template alone given directly to `record`.
    let c = ServicePointRegistry::new();
    let (callback, _) = TestCallback::new("callback");
    c.record("vpn-p1", Implementation::Callback(callback))
        .expected();
    let t = Arc::new(template_point("gabarits/vpn", "vpn-p1"));
    let denial = c.record("vpn-p1", Implementation::OnlyTemplate(t));
    assert!(
        matches!(&denial, Err(e) if point_already(e, "vpn-p1")),
        "callback then template alone : {denial:?}"
    );
    assert!(matches!(
        c.obtain("vpn-p1").expected(),
        Implementation::Callback(_)
    ));

    // Two templates on the same point: same rule.
    let d = ServicePointRegistry::new();
    d.record_template(template_point("gabarits/premier", "vpn-p1"))
        .expected();
    let denial = d.record_template(template_point("gabarits/second", "vpn-p1"));
    assert!(
        matches!(&denial, Err(e) if point_already(e, "vpn-p1")),
        "deux templates : {denial:?}"
    );
    let remains = d.obtain("vpn-p1").expected();
    assert_eq!(template_name(&remains), Some("gabarits/premier".to_owned()));
}

// exigence: NSO-SERVICE-MAPPING-03
#[test]
fn servicepoint_point_unknown() {
    let registry = ServicePointRegistry::new();
    let empty = registry.obtain("absent");
    assert!(
        matches!(&empty, Err(ServiceError::UnknownServicePoint { point }) if point == "absent"),
        "empty registry : {empty:?}"
    );

    // Same answer when the registry contains other points.
    let (callback, _) = TestCallback::new("autre");
    registry
        .record("present", Implementation::Callback(callback))
        .expected();
    let other = registry.obtain("absent");
    assert!(
        matches!(&other, Err(ServiceError::UnknownServicePoint { point }) if point == "absent"),
        "non-empty registry : {other:?}"
    );
    assert!(registry.obtain("present").is_ok());

    // An empty name is never registered: it is returned as an unknown point.
    let (callback, _) = TestCallback::new("vide");
    let denial = registry.record("", Implementation::Callback(callback));
    assert!(
        matches!(&denial, Err(ServiceError::UnknownServicePoint { point }) if point.is_empty()),
        "empty name : {denial:?}"
    );
    assert_eq!(registry.points(), vec!["present".to_owned()]);
}

// exigence: BRIEF-TEST-1
#[test]
fn servicepoint_points_sorted() {
    let registry = ServicePointRegistry::new();
    for name in ["z", "a", "m"] {
        let (callback, _) = TestCallback::new("x");
        registry
            .record(name, Implementation::Callback(callback))
            .expected();
    }
    assert_eq!(
        registry.points(),
        vec!["a".to_owned(), "m".to_owned(), "z".to_owned()]
    );

    // Templates are ordered the same way.
    registry
        .record_template(template_point("gabarits/b", "b"))
        .expected();
    assert_eq!(
        registry.points(),
        vec![
            "a".to_owned(),
            "b".to_owned(),
            "m".to_owned(),
            "z".to_owned()
        ]
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-07
#[test]
fn servicepoint_template_without_attribute_rejected() {
    let registry = ServicePointRegistry::new();
    let denial = registry.record_template(template("gabarits/sans-point", ""));
    assert!(
        matches!(&denial, Err(e) if root_invalid(e)),
        "Template(RacineInvalide) expected, got {denial:?}"
    );
    assert!(registry.points().is_empty(), "nothing is registered");
}

// exigence: NSO-TEMPLATE-STRUCTURE-07
#[test]
fn servicepoint_template_callback_type_rejected() {
    let registry = ServicePointRegistry::new();
    let denial = registry.record_template(template(
        "gabarits/pre",
        r#" servicepoint="vpn-p9" cbtype="pre-modification""#,
    ));
    assert!(
        matches!(&denial, Err(e) if cbtype_unsupported(e)),
        "InstructionNonSupportee(cbtype) expected, got {denial:?}"
    );
    assert!(registry.points().is_empty(), "nothing is registered");

    // The callback type error takes precedence over the conflict error: the point is already taken.
    registry
        .record_template(template_point("gabarits/vpn", "vpn-p9"))
        .expected();
    let denial = registry.record_template(template(
        "gabarits/post",
        r#" servicepoint="vpn-p9" cbtype="post-modification""#,
    ));
    assert!(
        matches!(&denial, Err(e) if cbtype_unsupported(e)),
        "the callback type is checked before the conflict : {denial:?}"
    );
    let remains = registry.obtain("vpn-p9").expected();
    assert_eq!(template_name(&remains), Some("gabarits/vpn".to_owned()));
}

// exigence: NSO-TEMPLATE-STRUCTURE-14
#[test]
fn servicepoint_recordings_concurrent() {
    const TURNS: usize = 50;
    for turn in 0..TURNS {
        let registry = Arc::new(ServicePointRegistry::new());
        let barrier = Arc::new(Barrier::new(10));
        let (rappel_a, appels_a) = TestCallback::new("a");
        let (rappel_b, appels_b) = TestCallback::new("b");

        // Eight threads each register a distinct point; two threads compete for "dispute".
        // Each thread returns 1 (registered), 2 (PointServiceDejaEnregistre) or 0 (other result).
        let (distinct_items, disputed) = std::thread::scope(|s| {
            let mut distinct_children = Vec::new();
            for i in 0..8 {
                let registry = registry.clone();
                let barrier = barrier.clone();
                distinct_children.push(s.spawn(move || {
                    let (callback, _) = TestCallback::new("distinct");
                    barrier.wait();
                    registry
                        .record(&format!("p{i}"), Implementation::Callback(callback))
                        .is_ok()
                }));
            }
            let mut disputed_children = Vec::new();
            for callback in [rappel_a.clone(), rappel_b.clone()] {
                let registry = registry.clone();
                let barrier = barrier.clone();
                disputed_children.push(s.spawn(move || {
                    barrier.wait();
                    match registry.record("dispute", Implementation::Callback(callback)) {
                        Ok(()) => 1u8,
                        Err(e) if point_already(&e, "dispute") => 2u8,
                        Err(_) => 0u8,
                    }
                }));
            }
            let distinct_items: Vec<bool> = distinct_children
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .collect();
            let disputed: Vec<u8> = disputed_children
                .into_iter()
                .map(|h| h.join().unwrap_or(0))
                .collect();
            (distinct_items, disputed)
        });

        assert_eq!(
            distinct_items,
            vec![true; 8],
            "tour {turn} : points distincts"
        );
        let mut sorted_entries = disputed.clone();
        sorted_entries.sort_unstable();
        assert_eq!(
            sorted_entries,
            vec![1, 2],
            "turn {turn} : exactly one thread succeeds, the other receives PointServiceDejaEnregistre"
        );

        // The eight distinct points and the disputed point are there, sorted.
        let mut expected_all: Vec<String> = (0..8).map(|i| format!("p{i}")).collect();
        expected_all.push("dispute".to_owned());
        expected_all.sort();
        assert_eq!(registry.points(), expected_all, "tour {turn}");

        // The guarded implementation is that of the winning thread.
        let kept = callback_of(registry.obtain("dispute").expected());
        assert!(kept.is_some());
        let Some(kept) = kept else { return };
        let data = DataTree::new(ctx());
        let context = TemplateContext::new(&data, p("/t-vide:racine"), Arc::new(WithoutDevice));
        let effects = kept.create(&context).expected();
        let has_won = disputed.first() == Some(&1);
        let expected_mark = if has_won { "a" } else { "b" };
        assert_eq!(effects, Effects::new(vec![effect(expected_mark)]));
        assert_eq!(appels_a.load(Ordering::SeqCst), usize::from(has_won));
        assert_eq!(appels_b.load(Ordering::SeqCst), usize::from(!has_won));
    }
}
