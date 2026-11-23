//! compatibility target XPath conformance tests (`nos-data`):
//! - NSO string-order relational comparisons (`'9' > '11'`, `number()`)
//! - `deref`, `re-match`, `string-compare`, `compare`, `min`, `max`, `avg`,
//!   `band`, `bor`, `bxor`, `bnot`, `sort-by` (with `tailf:secondary-index`)

use std::sync::Arc;

use nos_data::errors::XPathError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::xpath::{
    Expression, Prefixes, XPathContext, XPathValue, nso_core_functions, nso_extension_functions,
};
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const TAILF_COMMON_STUB: &str = r#"
module tailf-common {
  yang-version 1.1;
  namespace "http://tail-f.com/yang/common";
  prefix tailf;
  extension secondary-index { argument name; }
  extension index-leafs { argument value; }
}
"#;

const MODEL: &str = r#"
module nso-xp {
  yang-version 1.1;
  namespace "urn:test:nso-xp";
  prefix nx;
  import tailf-common { prefix tailf; }

  container data {
    leaf num-a { type uint16; }
    leaf num-b { type uint16; }
    leaf dec-a { type decimal64 { fraction-digits 2; } }
    leaf dec-b { type decimal64 { fraction-digits 2; } }
    leaf str-a { type string; }
    leaf flag-a { type boolean; }
    leaf empty-leaf { type empty; }
    leaf level {
      type enumeration {
        enum low { value 100; }
        enum medium { value 50; }
        enum high { value 10; }
      }
    }
    leaf level2 {
      type enumeration {
        enum low { value 100; }
        enum medium { value 50; }
        enum high { value 10; }
      }
    }
    leaf ref-item {
      type leafref { path "/nx:data/nx:item/nx:name"; }
    }
    leaf inst-ref {
      type instance-identifier { require-instance false; }
    }
    leaf-list score { type uint16; }
    leaf-list label { type string; }
    list item {
      key name;
      tailf:secondary-index "by-prio" {
        tailf:index-leafs "prio name";
      }
      tailf:secondary-index "by-level" {
        tailf:index-leafs "severity name";
      }
      leaf name { type string; }
      leaf prio { type uint16; }
      leaf severity {
        type enumeration {
          enum low { value 100; }
          enum medium { value 50; }
          enum high { value 10; }
        }
      }
    }
  }
}
"#;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what}: {e:?}"),
    }
}

fn compile_schema() -> Arc<YangContext> {
    let b = ok(
        ContextBuilder::new().add_module_text(TAILF_COMMON_STUB, FormatSource::Yang),
        "tailf-common stub",
    );
    let b = ok(b.add_module_text(MODEL, FormatSource::Yang), "nso-xp model");
    Arc::new(ok(b.compile(), "compile schema"))
}

fn norm(tree: &DataTree, text: &str) -> DataPath {
    if text.is_empty() || text == "/" {
        return DataPath::root();
    }
    let parsed = ok(DataPath::parse(text), "parse path");
    ok(parsed.resolve(tree.schema()), "resolve path").0
}

fn set(tree: &mut DataTree, path: &str, val: &str) {
    let p = norm(tree, path);
    ok(tree.define_text(&p, val), "define leaf");
}

fn build_tree() -> DataTree {
    let mut tree = DataTree::new(compile_schema());
    set(&mut tree, "/nso-xp:data/num-a", "9");
    set(&mut tree, "/nso-xp:data/num-b", "11");
    set(&mut tree, "/nso-xp:data/dec-a", "1.50");
    set(&mut tree, "/nso-xp:data/dec-b", "2.25");
    set(&mut tree, "/nso-xp:data/str-a", "hello");
    set(&mut tree, "/nso-xp:data/flag-a", "true");
    set(&mut tree, "/nso-xp:data/level", "low");
    set(&mut tree, "/nso-xp:data/level2", "high");
    set(&mut tree, "/nso-xp:data/score[.='10']", "10");
    set(&mut tree, "/nso-xp:data/score[.='20']", "20");
    set(&mut tree, "/nso-xp:data/score[.='30']", "30");
    set(&mut tree, "/nso-xp:data/label[.='alpha']", "alpha");
    set(&mut tree, "/nso-xp:data/label[.='beta']", "beta");

    set(&mut tree, "/nso-xp:data/item[name='i1']/prio", "100");
    set(&mut tree, "/nso-xp:data/item[name='i1']/severity", "high");
    set(&mut tree, "/nso-xp:data/item[name='i2']/prio", "9");
    set(&mut tree, "/nso-xp:data/item[name='i2']/severity", "low");
    set(&mut tree, "/nso-xp:data/item[name='i3']/prio", "11");
    set(&mut tree, "/nso-xp:data/item[name='i3']/severity", "medium");
    set(&mut tree, "/nso-xp:data/item[name='i4']/prio", "9");
    set(&mut tree, "/nso-xp:data/item[name='i4']/severity", "low");

    set(&mut tree, "/nso-xp:data/ref-item", "i2");
    set(
        &mut tree,
        "/nso-xp:data/inst-ref",
        "/nso-xp:data/item[name='i3']",
    );
    tree
}

fn prefixes() -> Prefixes {
    Prefixes::new()
        .with("nx", "nso-xp")
        .with_current_module("nso-xp")
}

fn eval(ctx: &XPathContext<'_>, expr: &str) -> XPathValue {
    let parsed = ok(Expression::parse(expr, &prefixes()), expr);
    ok(parsed.evaluate(ctx), expr)
}

#[test]
fn nso_extension_function_lists() {
    assert_eq!(nso_core_functions().len(), 4);
    let mut names: Vec<&str> = nso_extension_functions()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "avg",
            "band",
            "bnot",
            "bor",
            "bxor",
            "compare",
            "max",
            "min",
            "sort-by",
            "string-compare"
        ]
    );
}

#[test]
fn string_relational_comparison_vs_number() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();
    assert!(ctx.string_comparison());
    // Two strings compare in string order: '9' > '11' is true.
    assert_eq!(eval(&ctx, "'9' > '11'"), XPathValue::Boolean(true));
    assert_eq!(eval(&ctx, "'9' < '11'"), XPathValue::Boolean(false));
    assert_eq!(eval(&ctx, "'abc' <= 'abd'"), XPathValue::Boolean(true));
    assert_eq!(eval(&ctx, "'abd' >= 'abc'"), XPathValue::Boolean(true));
    // With number(), numeric comparison applies: 9 > 11 is false.
    assert_eq!(eval(&ctx, "number('9') > '11'"), XPathValue::Boolean(false));
    assert_eq!(
        eval(&ctx, "number('9') < number('11')"),
        XPathValue::Boolean(true)
    );
    // String variables compare in string order; comparing a string variable to a number is numeric.
    let ctx_vars = ctx
        .with_variable("a", XPathValue::Chain("9".into()))
        .with_variable("b", XPathValue::Chain("11".into()));
    assert_eq!(eval(&ctx_vars, "$a > $b"), XPathValue::Boolean(true));
    assert_eq!(
        eval(&ctx_vars, "number($a) > $b"),
        XPathValue::Boolean(false)
    );
    assert_eq!(eval(&ctx_vars, "$a < 11"), XPathValue::Boolean(true));
}

#[test]
fn string_compare_function() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();
    assert_eq!(
        eval(&ctx, "string-compare('9', '11')"),
        XPathValue::Count(1.0)
    );
    assert_eq!(
        eval(&ctx, "string-compare('11', '9')"),
        XPathValue::Count(-1.0)
    );
    assert_eq!(
        eval(&ctx, "string-compare('same', 'same')"),
        XPathValue::Count(0.0)
    );
    assert_eq!(eval(&ctx, "string-compare(9, 11)"), XPathValue::Count(1.0));
    let err = Expression::parse("string-compare('a')", &prefixes())
        .unwrap()
        .evaluate(&ctx);
    assert!(matches!(err, Err(XPathError::Type { .. })));
}

#[test]
fn compare_function_constants_typed_leaves_enum_and_nan() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();

    // Two constants -> string-compare ('9' > '11' => 1).
    assert_eq!(eval(&ctx, "compare('9', '11')"), XPathValue::Count(1.0));
    assert_eq!(eval(&ctx, "compare('a', 'b')"), XPathValue::Count(-1.0));
    assert_eq!(eval(&ctx, "compare('x', 'x')"), XPathValue::Count(0.0));

    // Typed numeric leaf vs string/number constant: uint16(9) < 11 => -1!
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:num-a, '11')"),
        XPathValue::Count(-1.0)
    );
    assert_eq!(
        eval(&ctx, "compare('11', /nx:data/nx:num-a)"),
        XPathValue::Count(1.0)
    );
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:num-a, /nx:data/nx:num-b)"),
        XPathValue::Count(-1.0)
    );
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:num-a, '+9')"),
        XPathValue::Count(0.0)
    );

    // Typed decimal64 comparison.
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:dec-a, '2.25')"),
        XPathValue::Count(-1.0)
    );
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:dec-a, '1.5')"),
        XPathValue::Count(0.0)
    );

    // Typed boolean comparison: false < true.
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:flag-a, 'false')"),
        XPathValue::Count(1.0)
    );

    // Enumeration: declaration order (low declared before medium before high, even though values are 100, 50, 10).
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:level, 'high')"),
        XPathValue::Count(-1.0)
    );
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:level2, 'medium')"),
        XPathValue::Count(1.0)
    );
    assert_eq!(
        eval(&ctx, "compare(/nx:data/nx:level, /nx:data/nx:level2)"),
        XPathValue::Count(-1.0)
    );

    // NaN cases: empty node-set, non-leaf (container/list), impossible conversion.
    for expr in [
        "compare(/nx:data/nx:absent, '1')",
        "compare('1', /nx:data/nx:absent)",
        "compare(/nx:data, 'x')",
        "compare(/nx:data/nx:item[nx:name='i1'], 'x')",
        "compare(/nx:data/nx:num-a, 'not-a-number')",
        "compare(/nx:data/nx:num-a, '999999')",
        "compare(/nx:data/nx:level, 'nonexistent-enum')",
    ] {
        match eval(&ctx, expr) {
            XPathValue::Count(n) => assert!(n.is_nan(), "{expr} should be NaN, got {n}"),
            other => panic!("{expr} expected Count(NaN), got {other:?}"),
        }
    }
}

#[test]
fn min_max_avg_functions() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();

    assert_eq!(
        eval(&ctx, "min(/nx:data/nx:score)"),
        XPathValue::Count(10.0)
    );
    assert_eq!(
        eval(&ctx, "max(/nx:data/nx:score)"),
        XPathValue::Count(30.0)
    );
    assert_eq!(
        eval(&ctx, "avg(/nx:data/nx:score)"),
        XPathValue::Count(20.0)
    );

    for expr in [
        "min(/nx:data/nx:absent)",
        "max(/nx:data/nx:absent)",
        "avg(/nx:data/nx:absent)",
        "avg(/nx:data/nx:label)",
        "min(/nx:data/nx:label)",
        "max(/nx:data/nx:label)",
    ] {
        match eval(&ctx, expr) {
            XPathValue::Count(n) => assert!(n.is_nan(), "{expr} should be NaN, got {n}"),
            other => panic!("{expr} expected Count(NaN), got {other:?}"),
        }
    }

    // Wrong argument type (non-node-set) -> Type error.
    let err = Expression::parse("avg(123)", &prefixes())
        .unwrap()
        .evaluate(&ctx);
    assert!(matches!(err, Err(XPathError::Type { .. })));
}

#[test]
fn bitwise_band_bor_bxor_bnot_functions() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();

    assert_eq!(eval(&ctx, "band(6, 3)"), XPathValue::Count(2.0));
    assert_eq!(eval(&ctx, "bor(4, 3)"), XPathValue::Count(7.0));
    assert_eq!(eval(&ctx, "bxor(5, 3)"), XPathValue::Count(6.0));
    assert_eq!(eval(&ctx, "bnot(0)"), XPathValue::Count(-1.0));
    assert_eq!(eval(&ctx, "bnot(-1)"), XPathValue::Count(0.0));
    assert_eq!(eval(&ctx, "band('12', '10')"), XPathValue::Count(8.0));

    // Non-integer or NaN/Infinity -> NaN.
    for expr in [
        "band(1.5, 3)",
        "bor(1, 2.5)",
        "bxor('abc', 1)",
        "bnot(3.14)",
        "bnot('xyz')",
        "band(1 div 0, 1)",
    ] {
        match eval(&ctx, expr) {
            XPathValue::Count(n) => assert!(n.is_nan(), "{expr} should be NaN, got {n}"),
            other => panic!("{expr} expected Count(NaN), got {other:?}"),
        }
    }

    // Wrong arity -> Type error.
    assert!(matches!(
        Expression::parse("band(1)", &prefixes())
            .unwrap()
            .evaluate(&ctx),
        Err(XPathError::Type { .. })
    ));
    assert!(matches!(
        Expression::parse("bnot(1, 2)", &prefixes())
            .unwrap()
            .evaluate(&ctx),
        Err(XPathError::Type { .. })
    ));
}

#[test]
fn sort_by_secondary_index_typed_and_multi_leaf() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();

    // `by-prio` has index-leafs "prio name" (prio is uint16: 9 < 11 < 100, NOT string order!).
    let XPathValue::Nodes(sorted) = eval(&ctx, "sort-by(/nx:data/nx:item, 'by-prio')") else {
        panic!("expected node-set");
    };
    let paths: Vec<String> = sorted.iter().map(ToString::to_string).collect();
    assert_eq!(
        paths,
        vec![
            "/nso-xp:data/item[name='i2']",
            "/nso-xp:data/item[name='i4']",
            "/nso-xp:data/item[name='i3']",
            "/nso-xp:data/item[name='i1']",
        ]
    );

    // `by-level` sorts by enumeration declaration order (low < medium < high), then name.
    let XPathValue::Nodes(sorted_lvl) = eval(&ctx, "sort-by(/nx:data/nx:item, 'by-level')") else {
        panic!("expected node-set");
    };
    let lvl_paths: Vec<String> = sorted_lvl.iter().map(ToString::to_string).collect();
    assert_eq!(
        lvl_paths,
        vec![
            "/nso-xp:data/item[name='i2']",
            "/nso-xp:data/item[name='i4']",
            "/nso-xp:data/item[name='i3']",
            "/nso-xp:data/item[name='i1']",
        ]
    );

    // Empty set returns empty set.
    assert_eq!(
        eval(&ctx, "sort-by(/nx:data/nx:absent, 'by-prio')"),
        XPathValue::Nodes(Vec::new())
    );
}

#[test]
fn deref_and_re_match_conformance() {
    let tree = build_tree();
    let ctx = XPathContext::new(&tree, &DataPath::root()).with_nso_extensions();

    // deref on leafref
    assert_eq!(
        eval(&ctx, "deref(/nx:data/nx:ref-item)"),
        XPathValue::Nodes(vec![norm(&tree, "/nso-xp:data/item[name='i2']/name")])
    );
    // deref on instance-identifier
    assert_eq!(
        eval(&ctx, "deref(/nx:data/nx:inst-ref)"),
        XPathValue::Nodes(vec![norm(&tree, "/nso-xp:data/item[name='i3']")])
    );
    // deref on multi-node set uses first node only
    assert_eq!(
        eval(&ctx, "deref(/nx:data/nx:ref-item | /nx:data/nx:inst-ref)"),
        XPathValue::Nodes(vec![norm(&tree, "/nso-xp:data/item[name='i2']/name")])
    );
    // deref on non-reference leaf -> empty set
    assert_eq!(
        eval(&ctx, "deref(/nx:data/nx:str-a)"),
        XPathValue::Nodes(Vec::new())
    );
    // deref on dangling instance-identifier -> empty set
    let mut dangling_tree = build_tree();
    set(
        &mut dangling_tree,
        "/nso-xp:data/inst-ref",
        "/nso-xp:data/item[name='missing']",
    );
    let dangling_ctx = XPathContext::new(&dangling_tree, &DataPath::root()).with_nso_extensions();
    assert_eq!(
        eval(&dangling_ctx, "deref(/nx:data/nx:inst-ref)"),
        XPathValue::Nodes(Vec::new())
    );
    // avg fails with NaN if any node in the set cannot be converted to a number
    let mut mixed_tree = build_tree();
    set(&mut mixed_tree, "/nso-xp:data/label[.='10']", "10");
    let mixed_ctx = XPathContext::new(&mixed_tree, &DataPath::root()).with_nso_extensions();
    match eval(&mixed_ctx, "avg(/nx:data/nx:label)") {
        XPathValue::Count(n) => assert!(n.is_nan(), "mixed avg must be NaN, got {n}"),
        other => panic!("expected NaN, got {other:?}"),
    }
    // re-match anchored at both ends (XML Schema regex)
    assert_eq!(
        eval(&ctx, "re-match('hello', 'hel+o')"),
        XPathValue::Boolean(true)
    );
    assert_eq!(
        eval(&ctx, "re-match('xhello', 'hel+o')"),
        XPathValue::Boolean(false)
    );
    assert_eq!(
        eval(&ctx, "re-match('hellox', 'hel+o')"),
        XPathValue::Boolean(false)
    );
}
