//! Regression tests of the review: the store format keeps the member of a `union` leaf (the
//! `string` form of "42" is not the `uint8` 42), and keeps reading entries written without it.

use std::sync::Arc;

use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
use nos_store::format::{
    LogEntry, RecordedChange, RecordedCommit, SchemasProvider, decode_entry, decode_tree,
    encode_entry, encode_tree,
};
use nos_yang::context::{ContextBuilder, FormatSource, SchemaFingerprint, YangContext};

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

const UNION: &str = r#"
module ex-un {
  yang-version 1.1; namespace "urn:nos:test:un"; prefix u;
  container conf {
    leaf id { type union { type uint8; type string; } }
    leaf plain { type string; }
  }
}
"#;

fn schema() -> Arc<YangContext> {
    let builder = succeeded(
        ContextBuilder::new().add_module_text(UNION, FormatSource::Yang),
        "add the module",
    );
    Arc::new(succeeded(builder.compile(), "compile the schema"))
}

struct One(Arc<YangContext>);

impl SchemasProvider for One {
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        (self.0.fingerprint() == fingerprint).then(|| Arc::clone(&self.0))
    }
}

fn leaf(name: &str) -> DataPath {
    succeeded(DataPath::parse(&format!("/ex-un:conf/{name}")), "leaf path")
}

fn tree_with(schema: &Arc<YangContext>, value: DataValue) -> DataTree {
    let mut tree = DataTree::new(Arc::clone(schema));
    succeeded(tree.define_leaf(&leaf("id"), value), "define id");
    tree
}

fn value_of(tree: &DataTree) -> Option<DataValue> {
    tree.obtain(&leaf("id")).and_then(|v| v.value().cloned())
}

#[test]
fn string_member_of_a_union_survives_the_tree_round_trip() {
    let schema = schema();
    for value in [DataValue::Chain("42".to_owned()), DataValue::Uint8(42)] {
        let tree = tree_with(&schema, value.clone());
        let bytes = encode_tree(&tree).expect("encode");
        let reread = decode_tree(&bytes, &schema).expect("decode");
        assert_eq!(value_of(&reread), Some(value));
    }
}

#[test]
fn plain_values_keep_the_original_bytes() {
    // No pinned flag is written for a value the lexical reading gives back unchanged: stores
    // written before the change stay byte-identical and readable.
    let schema = schema();
    let mut tree = DataTree::new(Arc::clone(&schema));
    tree.define_text(&leaf("plain"), "x").expect("define");
    tree.define_leaf(&leaf("id"), DataValue::Chain("abc".to_owned()))
        .expect("define id");
    let bytes = encode_tree(&tree).expect("encode");
    let reread = decode_tree(&bytes, &schema).expect("decode");
    assert_eq!(reread, tree);
    // The flag 0x10 only follows the path text of a pinned leaf.
    let pinned = encode_tree(&tree_with(&schema, DataValue::Chain("42".to_owned()))).expect("pin");
    let unpinned = encode_tree(&tree_with(&schema, DataValue::Uint8(42))).expect("no pin");
    assert_ne!(pinned, unpinned);
    assert_eq!(pinned.len(), unpinned.len());
}

#[test]
fn string_member_survives_a_logged_value_change() {
    let schema = schema();
    let before = tree_with(&schema, DataValue::Chain("42".to_owned()));
    let after = tree_with(&schema, DataValue::Chain("43".to_owned()));
    let difference = diff(&before, &after).expect("difference");
    let entry = LogEntry {
        index: 1,
        term: 0,
        commit: RecordedCommit {
            author: "test".to_owned(),
            message: "change".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![RecordedChange::Config {
                device: DeviceId::new("r1").expect("device"),
                base: Some(CommitNumber(0)),
                fingerprint_schema: schema.fingerprint(),
                difference,
            }],
        },
    };
    let bytes = encode_entry(&entry).expect("encode");
    let reread = decode_entry(&bytes, &One(Arc::clone(&schema))).expect("decode");
    let RecordedChange::Config { difference, .. } = &reread.commit.changes[0] else {
        panic!("a config change was expected");
    };
    let mut rebuilt = before.clone();
    nos_data::diff::apply(&mut rebuilt, difference).expect("apply");
    assert_eq!(value_of(&rebuilt), Some(DataValue::Chain("43".to_owned())));
}
