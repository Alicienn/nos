//! Regression tests of the external review (validation): bounds of leaf-lists, inactive
//! cases, `when` on absent nodes, `instance-identifier`, masking of nodes under a false
//! `when`, expression limits and the cost of the `when` evaluation.

use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_data::errors::{ValidationError, ValidationKind, ValidationReport};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::validation::{OptionsValidationComplete, validate_complete};
use nos_data::xpath::XPathLimits;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const MODULE: &str = r#"
module rv {
  yang-version 1.1; namespace "urn:nos:test:rv"; prefix rv;
  container c {
    leaf flag { type string; }
    leaf-list ll { type string; min-elements 2; max-elements 3; }
    choice ch {
      case a { leaf a1 { type string; } }
      case b { leaf-list bl { type string; min-elements 1; } }
    }
    container opt {
      when "../flag = 'on'";
      leaf-list ol { type string; min-elements 1; }
    }
    leaf m { when "../flag = 'on'"; type string; mandatory true; }
    leaf ptr { type instance-identifier; }
    leaf ptr-free { type instance-identifier { require-instance false; } }
    leaf target { type string; }
    leaf x { when "../flag = 'on'"; type string; }
    leaf y { type string; must "not(../x)"; }
    list item { key id; unique "k"; leaf id { type string; } leaf k { type string; }
      leaf w { when "../id != 'zzz'"; type string; } }
  }
}
"#;

fn ctx() -> Arc<YangContext> {
    let b = ContextBuilder::new()
        .add_module_text(MODULE, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("module: {e:?}"));
    Arc::new(b.compile().unwrap_or_else(|e| panic!("compilation: {e:?}")))
}

fn txt(tree: &mut DataTree, path: &str, value: &str) {
    tree.define_text(
        &DataPath::parse(path).unwrap_or_else(|e| panic!("path: {e:?}")),
        value,
    )
    .unwrap_or_else(|e| panic!("{path}: {e:?}"));
}

fn errors(tree: &DataTree) -> Vec<ValidationError> {
    errors_with(tree, &OptionsValidationComplete::default())
}

fn errors_with(tree: &DataTree, options: &OptionsValidationComplete) -> Vec<ValidationError> {
    match validate_complete(tree, options) {
        Ok(()) => Vec::new(),
        Err(ValidationReport { errors }) => errors,
    }
}

/// A tree with `ll` filled (2 entries) and `flag` off, valid by itself.
fn base() -> DataTree {
    let mut t = DataTree::new(ctx());
    txt(&mut t, "/rv:c/ll[.='1']", "1");
    txt(&mut t, "/rv:c/ll[.='2']", "2");
    t
}

#[test]
fn leaf_list_min_and_max_are_counted() {
    let t = base();
    assert_eq!(errors(&t), vec![], "two entries satisfy min 2 / max 3");

    let mut few = DataTree::new(ctx());
    txt(&mut few, "/rv:c/flag", "off");
    let e = errors(&few);
    assert!(
        e.iter().any(|e| matches!(
            &e.kind,
            ValidationKind::TooFewElements { name, minimum: 2, found: 0 } if name == "ll"
        )),
        "{e:?}"
    );

    let mut one = DataTree::new(ctx());
    txt(&mut one, "/rv:c/ll[.='1']", "1");
    let e = errors(&one);
    assert!(
        e.iter()
            .any(|e| matches!(&e.kind, ValidationKind::TooFewElements { found: 1, .. })),
        "{e:?}"
    );

    let mut many = base();
    txt(&mut many, "/rv:c/ll[.='3']", "3");
    assert_eq!(errors(&many), vec![]);
    txt(&mut many, "/rv:c/ll[.='4']", "4");
    let e = errors(&many);
    assert!(
        e.iter().any(|e| matches!(
            &e.kind,
            ValidationKind::TooManyElements { name, maximum: 3, found: 4 } if name == "ll"
        )),
        "{e:?}"
    );
}

#[test]
fn bounds_of_an_inactive_case_are_ignored() {
    // Case `a` is in use: the `min-elements` of the leaf-list of case `b` does not apply.
    let mut t = base();
    txt(&mut t, "/rv:c/a1", "x");
    assert_eq!(errors(&t), vec![]);
    // No case in use at all: still nothing to report for case `b`.
    assert_eq!(errors(&base()), vec![]);
    // Case `b` in use: its bound applies (one entry satisfies min 1).
    let mut b = base();
    txt(&mut b, "/rv:c/bl[.='v']", "v");
    assert_eq!(errors(&b), vec![]);
}

#[test]
fn bounds_under_a_false_when_are_ignored() {
    // `flag` is not `on`: `opt` is out of the accessible tree, its leaf-list is not required.
    let t = base();
    assert_eq!(errors(&t), vec![]);
    // `flag` is `on`: `opt` is required to hold an entry, and `m` (mandatory) is required too.
    let mut on = base();
    txt(&mut on, "/rv:c/flag", "on");
    let e = errors(&on);
    assert!(
        e.iter().any(|e| matches!(
            &e.kind,
            ValidationKind::TooFewElements { name, .. } if name == "ol"
        )),
        "{e:?}"
    );
}

#[test]
fn mandatory_leaf_with_its_own_when_is_checked_when_true() {
    let mut on = base();
    txt(&mut on, "/rv:c/flag", "on");
    txt(&mut on, "/rv:c/opt/ol[.='1']", "1");
    let e = errors(&on);
    assert!(
        e.iter().any(|e| matches!(
            &e.kind,
            ValidationKind::MissingMandatory { name } if name == "m"
        )),
        "{e:?}"
    );
    txt(&mut on, "/rv:c/m", "v");
    assert_eq!(errors(&on), vec![]);
    // `when` false: the absent mandatory leaf is not required.
    assert_eq!(errors(&base()), vec![]);
}

#[test]
fn instance_identifier_requires_its_instance() {
    let mut t = base();
    txt(&mut t, "/rv:c/ptr", "/rv:c/target");
    let e = errors(&t);
    assert!(
        e.iter()
            .any(|e| matches!(&e.kind, ValidationKind::InstanceRequired { .. })),
        "{e:?}"
    );
    txt(&mut t, "/rv:c/target", "t");
    assert_eq!(errors(&t), vec![]);

    let mut free = base();
    txt(&mut free, "/rv:c/ptr-free", "/rv:c/target");
    assert_eq!(errors(&free), vec![], "require-instance false: no check");
}

#[test]
fn must_does_not_see_nodes_under_a_false_when() {
    // `x` is present although its `when` is false: it is reported (WhenFalse) but the `must`
    // of `y` ("not(../x)") reads a tree where `x` does not exist.
    let mut t = base();
    txt(&mut t, "/rv:c/x", "1");
    txt(&mut t, "/rv:c/y", "1");
    let e = errors(&t);
    assert!(
        e.iter()
            .any(|e| matches!(&e.kind, ValidationKind::WhenFalse { .. })),
        "{e:?}"
    );
    assert!(
        !e.iter()
            .any(|e| matches!(&e.kind, ValidationKind::MustViolation { .. })),
        "{e:?}"
    );
}

#[test]
fn expression_limits_apply_to_the_text_of_model_expressions() {
    let mut t = base();
    txt(&mut t, "/rv:c/y", "1");
    let strict = OptionsValidationComplete {
        limits: XPathLimits {
            text_length: 4,
            ..XPathLimits::default()
        },
        ..OptionsValidationComplete::default()
    };
    let e = errors_with(&t, &strict);
    assert!(
        e.iter()
            .any(|e| matches!(&e.kind, ValidationKind::InvalidExpression { .. })),
        "{e:?}"
    );
    assert_eq!(errors(&t), vec![]);
}

#[test]
fn when_evaluation_cost_does_not_explode_with_many_entries() {
    let mut t = base();
    for n in 0..1500 {
        txt(
            &mut t,
            &format!("/rv:c/item[id='i{n}']/k"),
            &format!("k{n}"),
        );
        txt(&mut t, &format!("/rv:c/item[id='i{n}']/w"), "w");
    }
    let start = Instant::now();
    assert_eq!(errors(&t), vec![]);
    assert!(
        start.elapsed() < Duration::from_secs(60),
        "validation took {:?}",
        start.elapsed()
    );
}
