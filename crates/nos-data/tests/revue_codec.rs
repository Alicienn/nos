//! Regression tests of the external review (codecs): choices in JSON, union members.

use std::sync::Arc;

use nos_data::codec_json::{JsonDecodingContext, JsonDecodingOptions, decoder_json};
use nos_data::errors::DataError;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

const YANG: &str = r#"
module rc {
  yang-version 1.1; namespace "urn:nos:test:rc"; prefix rc;
  container c {
    choice ch {
      case a { leaf a1 { type string; } leaf a2 { type string; } }
      case b { leaf b1 { type string; } }
    }
    leaf num { type uint8; }
    leaf patterned { type union { type uint8; type string { pattern "[0-9]+"; } } }
    leaf plain { type union { type uint8; type string; } }
    leaf maybe { type union { type uint8; type empty; } }
    leaf by-ref { type union {
      type leafref { path "../num"; require-instance false; }
      type boolean;
    } }
  }
}
"#;

fn ctx() -> Arc<YangContext> {
    let b = ContextBuilder::new()
        .add_module_text(YANG, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("module: {e:?}"));
    Arc::new(b.compile().unwrap_or_else(|e| panic!("compilation: {e:?}")))
}

fn read(json: &str) -> Result<DataTree, DataError> {
    decoder_json(
        &ctx(),
        json.as_bytes(),
        &JsonDecodingContext::Data,
        &JsonDecodingOptions::default(),
    )
}

fn value(tree: &DataTree, path: &str) -> Option<DataValue> {
    tree.obtain(&DataPath::parse(path).unwrap_or_else(|e| panic!("path: {e:?}")))
        .and_then(|v| v.value().cloned())
}

#[test]
fn json_rejects_two_cases_of_one_choice() {
    assert!(matches!(
        read(r#"{"rc:c":{"a1":"x","b1":"y"}}"#),
        Err(DataError::MultipleCases { .. })
    ));
    assert!(matches!(
        read(r#"{"rc:c":{"b1":"y","a2":"x"}}"#),
        Err(DataError::MultipleCases { .. })
    ));
    // Several nodes of the same case are fine.
    assert!(read(r#"{"rc:c":{"a1":"x","a2":"y"}}"#).is_ok());
}

#[test]
fn json_union_string_branch_applies_text_checks() {
    assert!(read(r#"{"rc:c":{"plain":"a\u0001b"}}"#).is_err());
    let long = "a".repeat(1024 * 1024 + 1);
    assert!(read(&format!(r#"{{"rc:c":{{"plain":"{long}"}}}}"#)).is_err());
    assert!(read(r#"{"rc:c":{"plain":"abc"}}"#).is_ok());
}

#[test]
fn union_string_with_pattern_conforms_when_a_number_member_also_matches() {
    let tree =
        read(r#"{"rc:c":{"patterned":"42"}}"#).unwrap_or_else(|e| panic!("json string 42: {e:?}"));
    assert_eq!(
        value(&tree, "/rc:c/patterned"),
        Some(DataValue::Chain("42".to_owned()))
    );
    let context = ctx();
    let node = context
        .node("/rc:c/patterned")
        .unwrap_or_else(|e| panic!("node: {e:?}"));
    assert!(DataValue::Chain("42".to_owned()).conforms_to(node).is_ok());
    assert!(DataValue::Chain("x".to_owned()).conforms_to(node).is_err());
    let mut tree = DataTree::new(ctx());
    tree.define_leaf(
        &DataPath::parse("/rc:c/patterned").unwrap_or_else(|e| panic!("path: {e:?}")),
        DataValue::Chain("42".to_owned()),
    )
    .unwrap_or_else(|e| panic!("define: {e:?}"));
}

#[test]
fn union_accepts_empty_and_leafref_members() {
    let tree =
        read(r#"{"rc:c":{"maybe":[null]}}"#).unwrap_or_else(|e| panic!("[null] in a union: {e:?}"));
    assert_eq!(value(&tree, "/rc:c/maybe"), Some(DataValue::Empty));
    let tree = read(r#"{"rc:c":{"num":7,"by-ref":7}}"#)
        .unwrap_or_else(|e| panic!("number for a leafref member: {e:?}"));
    assert_eq!(value(&tree, "/rc:c/by-ref"), Some(DataValue::Uint8(7)));
    let tree =
        read(r#"{"rc:c":{"by-ref":true}}"#).unwrap_or_else(|e| panic!("boolean member: {e:?}"));
    assert_eq!(value(&tree, "/rc:c/by-ref"), Some(DataValue::Boolean(true)));
}
