//! Regression tests of the external review (XPath): operator names as node names, strict
//! syntax of `/` and `node()`, containers of inactive cases.

use std::sync::Arc;

use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::xpath::{Expression, Prefixes, XPathContext, XPathValue};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const YANG: &str = r#"
module rx {
  yang-version 1.1; namespace "urn:nos:test:rx"; prefix rx;
  container c {
    leaf and { type string; }
    leaf or { type string; }
    leaf other { type string; }
    choice ch {
      case a { leaf a1 { type string; } }
      case b { container inner { leaf deep { type string; } } }
    }
  }
}
"#;

fn ctx() -> Arc<YangContext> {
    let b = ContextBuilder::new()
        .add_module_text(YANG, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("module: {e:?}"));
    Arc::new(b.compile().unwrap_or_else(|e| panic!("compilation: {e:?}")))
}

fn prefixes() -> Prefixes {
    Prefixes::new().with("rx", "rx").with_current_module("rx")
}

fn parse(text: &str) -> Result<Expression, nos_data::errors::XPathError> {
    Expression::parse(text, &prefixes())
}

fn tree() -> DataTree {
    let mut t = DataTree::new(ctx());
    t.define_text(
        &DataPath::parse("/rx:c/and").unwrap_or_else(|e| panic!("path: {e:?}")),
        "x",
    )
    .unwrap_or_else(|e| panic!("and: {e:?}"));
    t.define_text(
        &DataPath::parse("/rx:c/or").unwrap_or_else(|e| panic!("path: {e:?}")),
        "y",
    )
    .unwrap_or_else(|e| panic!("or: {e:?}"));
    t
}

fn eval_at(t: &DataTree, at: &str, text: &str) -> XPathValue {
    let e = parse(text).unwrap_or_else(|e| panic!("{text}: {e:?}"));
    let context = XPathContext::new(
        t,
        &DataPath::parse(at).unwrap_or_else(|e| panic!("path: {e:?}")),
    );
    e.evaluate(&context)
        .unwrap_or_else(|e| panic!("{text}: {e:?}"))
}

#[test]
fn nodes_named_and_or_are_steps() {
    let t = tree();
    assert_eq!(
        eval_at(&t, "/rx:c", "count(/rx:c/and) + count(/rx:c/or)"),
        XPathValue::Count(2.0)
    );
    assert_eq!(
        eval_at(&t, "/rx:c", "and = 'x' and or = 'y'"),
        XPathValue::Boolean(true)
    );
    assert_eq!(
        eval_at(&t, "/rx:c", "../c/and or ../c/or"),
        XPathValue::Boolean(true)
    );
}

#[test]
fn trailing_slash_and_open_node_test_are_syntax_errors() {
    assert!(parse("/rx:c/").is_err());
    assert!(parse("/rx:c/other/").is_err());
    assert!(parse("rx:c/").is_err());
    assert!(parse("/rx:c/node(").is_err());
    assert!(parse("/rx:c/text(").is_err());
    assert!(parse("/rx:c/node()").is_ok());
    assert!(parse("/").is_ok());
}

#[test]
fn container_of_an_inactive_case_is_not_materialised() {
    let mut t = tree();
    // Case `a` is in use: the empty container `inner` of case `b` does not exist.
    t.define_text(
        &DataPath::parse("/rx:c/a1").unwrap_or_else(|e| panic!("path: {e:?}")),
        "v",
    )
    .unwrap_or_else(|e| panic!("a1: {e:?}"));
    assert_eq!(eval_at(&t, "/rx:c", "count(inner)"), XPathValue::Count(0.0));
    assert_eq!(
        eval_at(&t, "/rx:c", "count(/rx:c/inner)"),
        XPathValue::Count(0.0)
    );
}
