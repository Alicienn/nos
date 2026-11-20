//! Regression tests of the external review (diff): `apply` checks the expected positions.

use std::sync::Arc;

use nos_data::diff::{ChangeKind, apply, diff};
use nos_data::errors::DataError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const YANG: &str = r#"
module rd {
  yang-version 1.1; namespace "urn:nos:test:rd"; prefix rd;
  container c {
    list item { key id; ordered-by user; leaf id { type string; } }
  }
}
"#;

fn ctx() -> Arc<YangContext> {
    let b = ContextBuilder::new()
        .add_module_text(YANG, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("module: {e:?}"));
    Arc::new(b.compile().unwrap_or_else(|e| panic!("compilation: {e:?}")))
}

fn tree(order: &[&str]) -> DataTree {
    let mut t = DataTree::new(ctx());
    for id in order {
        t.create(
            &DataPath::parse(&format!("/rd:c/item[id='{id}']"))
                .unwrap_or_else(|e| panic!("path: {e:?}")),
        )
        .unwrap_or_else(|e| panic!("create: {e:?}"));
    }
    t
}

fn order(t: &DataTree) -> Vec<String> {
    t.obtain(&DataPath::parse("/rd:c").unwrap_or_else(|e| panic!("path: {e:?}")))
        .map(|c| c.children().iter().map(|v| v.path().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn moved_entry_is_applied_when_the_prior_position_matches() {
    let a = tree(&["x", "y", "z"]);
    let b = tree(&["z", "x", "y"]);
    let d = diff(&a, &b).unwrap_or_else(|e| panic!("diff: {e:?}"));
    assert!(
        d.changes()
            .iter()
            .any(|c| matches!(c.kind, ChangeKind::Moved { .. }))
    );
    let mut target = a.clone();
    apply(&mut target, &d).unwrap_or_else(|e| panic!("apply: {e:?}"));
    assert_eq!(order(&target), order(&b));
}

#[test]
fn moved_entry_with_another_prior_position_is_a_conflict() {
    let a = tree(&["x", "y", "z"]);
    let b = tree(&["z", "x", "y"]);
    let d = diff(&a, &b).unwrap_or_else(|e| panic!("diff: {e:?}"));
    // Same entries, other order: the entry to move exists but not where the diff says.
    let mut other = tree(&["y", "z", "x"]);
    let before = order(&other);
    assert!(matches!(
        apply(&mut other, &d),
        Err(DataError::Conflict { .. })
    ));
    assert_eq!(order(&other), before, "the tree is unchanged");
}

#[test]
fn deleted_entry_with_another_former_position_is_a_conflict() {
    let a = tree(&["x", "y", "z"]);
    let b = tree(&["x", "z"]);
    let d = diff(&a, &b).unwrap_or_else(|e| panic!("diff: {e:?}"));
    let mut same = a.clone();
    apply(&mut same, &d).unwrap_or_else(|e| panic!("apply: {e:?}"));
    assert_eq!(order(&same), order(&b));
    // `y` exists with the same content but is not between x and z.
    let mut other = tree(&["y", "x", "z"]);
    assert!(matches!(
        apply(&mut other, &d),
        Err(DataError::Conflict { .. })
    ));
}
