//! Regression tests of the review of `history_path`: a path absent from the schema of one commit must
//! not abort the whole query, and a commit that removes and re-creates a device is not a removal.

use std::sync::Arc;

use nos_data::diff::diff;
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, NewCommit, Store, Timestamp};
use nos_store::errors::StorageError;
use nos_store::format::SchemasProvider;
use nos_store::history_log::{ChangeNature, TimeFilter};
use nos_yang::context::{ContextBuilder, FormatSource, SchemaFingerprint, YangContext};

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

const SCHEMA_A: &str = r#"
module ex-rev {
  yang-version 1.1; namespace "urn:nos:test:rev"; prefix r;
  revision 2026-01-01;
  container conf { leaf x { type string; } }
}
"#;

const SCHEMA_B: &str = r#"
module ex-rev {
  yang-version 1.1; namespace "urn:nos:test:rev"; prefix r;
  revision 2026-02-01;
  container conf { leaf x { type string; } leaf y { type string; } }
}
"#;

struct Schemas(Vec<Arc<YangContext>>);

impl SchemasProvider for Schemas {
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        self.0
            .iter()
            .find(|schema| schema.fingerprint() == fingerprint)
            .cloned()
    }
}

fn compile(text: &str) -> Arc<YangContext> {
    let builder = succeeded(
        ContextBuilder::new().add_module_text(text, FormatSource::Yang),
        "add the module",
    );
    Arc::new(succeeded(builder.compile(), "compile the schema"))
}

fn tree(schema: &Arc<YangContext>, leaves: &[(&str, &str)]) -> DataTree {
    let mut tree = DataTree::new(Arc::clone(schema));
    for (name, value) in leaves {
        let path = succeeded(
            DataPath::parse(&format!("/ex-rev:conf/{name}")),
            "leaf path",
        );
        succeeded(tree.define_text(&path, value), "define the leaf");
    }
    tree
}

fn commit(store: &Store, number: u64, changes: Vec<DeviceChange>) {
    succeeded(
        store.validate_commit(NewCommit {
            author: "test".to_owned(),
            message: format!("commit {number}"),
            timestamp: Timestamp(number),
            changes,
        }),
        "commit",
    );
}

fn path_numbers(changes: &[nos_store::history_log::PathChange]) -> Vec<u64> {
    changes.iter().map(|c| c.commit.number_value.0).collect()
}

#[test]
fn path_absent_from_one_schema_does_not_abort_the_history() {
    let (a, b) = (compile(SCHEMA_A), compile(SCHEMA_B));
    let schemas = Schemas(vec![Arc::clone(&a), Arc::clone(&b)]);
    let store = Store::in_memory().expect("in-memory store");
    let r1 = DeviceId::new("r1").expect("device");
    // Commit 1 under schema A (no leaf `y`); commit 2 rewrites the device under schema B and sets `y`.
    commit(
        &store,
        1,
        vec![
            DeviceChange::Record {
                device: r1.clone(),
                record: Some(Vec::new()),
            },
            DeviceChange::Config {
                device: r1.clone(),
                base: None,
                difference: diff(&DataTree::new(Arc::clone(&a)), &tree(&a, &[("x", "1")]))
                    .expect("difference"),
            },
        ],
    );
    let after = tree(&b, &[("x", "1"), ("y", "2")]);
    commit(
        &store,
        2,
        vec![
            DeviceChange::Record {
                device: r1.clone(),
                record: None,
            },
            DeviceChange::Record {
                device: r1.clone(),
                record: Some(Vec::new()),
            },
            DeviceChange::Config {
                device: r1.clone(),
                base: None,
                difference: diff(&DataTree::new(Arc::clone(&b)), &after).expect("difference"),
            },
        ],
    );
    let path = DataPath::parse("/ex-rev:conf/y").expect("path");
    let changes = store
        .history_path(&r1, &path, &TimeFilter::default(), &schemas)
        .expect("history of a path that only exists in the later schema");
    assert_eq!(path_numbers(&changes), vec![2]);
    // The commit removed and re-created the device: it is a creation of `y`, not a removal.
    assert_eq!(changes[0].nature, ChangeNature::Creation);
}

#[test]
fn path_unknown_to_every_schema_is_still_an_error() {
    let a = compile(SCHEMA_A);
    let schemas = Schemas(vec![Arc::clone(&a)]);
    let store = Store::in_memory().expect("in-memory store");
    let r1 = DeviceId::new("r1").expect("device");
    commit(
        &store,
        1,
        vec![
            DeviceChange::Record {
                device: r1.clone(),
                record: Some(Vec::new()),
            },
            DeviceChange::Config {
                device: r1.clone(),
                base: None,
                difference: diff(&DataTree::new(Arc::clone(&a)), &tree(&a, &[("x", "1")]))
                    .expect("difference"),
            },
        ],
    );
    let path = DataPath::parse("/ex-rev:conf/nothing").expect("path");
    let error = store
        .history_path(&r1, &path, &TimeFilter::default(), &schemas)
        .expect_err("no schema knows the path");
    assert!(
        matches!(error, StorageError::InvalidPath { .. }),
        "{error:?}"
    );
    let _ = CommitNumber(1);
}
