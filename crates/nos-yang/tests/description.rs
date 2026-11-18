//! YANG descriptions exposed by `NodeSchema::description` (CLI help and completion).

use std::path::Path;

use nos_yang::context::{ContextBuilder, YangContext};

fn context() -> YangContext {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/description");
    match ContextBuilder::new()
        .search_path(&folder)
        .load_module("ex-description", None)
        .and_then(|c| c.compile())
    {
        Ok(c) => c,
        Err(e) => panic!("compilation impossible : {e}"),
    }
}

// exigence: BRIEF-TEST-2
#[test]
fn description_of_nodes() {
    let ctx = context();
    let boxed = match ctx.node("/ex-description:boite") {
        Ok(n) => n,
        Err(e) => panic!("box: {e}"),
    };
    assert_eq!(boxed.description(), Some("A test box. Second sentence."));
    let name = match ctx.node("/ex-description:boite/nom") {
        Ok(n) => n,
        Err(e) => panic!("name: {e}"),
    };
    assert_eq!(name.description(), Some("Name of the box."));
    let without = match ctx.node("/ex-description:boite/sans") {
        Ok(n) => n,
        Err(e) => panic!("without: {e}"),
    };
    assert_eq!(without.description(), None);
}
