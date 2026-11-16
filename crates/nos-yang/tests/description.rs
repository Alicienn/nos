//! Descriptions YANG exposées par `NodeSchema::description` (aide et complétion de la CLI).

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
        Err(e) => panic!("boite : {e}"),
    };
    assert_eq!(
        boxed.description(),
        Some("Une boîte de test. Deuxième phrase.")
    );
    let name = match ctx.node("/ex-description:boite/nom") {
        Ok(n) => n,
        Err(e) => panic!("nom : {e}"),
    };
    assert_eq!(name.description(), Some("Nom de la boîte."));
    let without = match ctx.node("/ex-description:boite/sans") {
        Ok(n) => n,
        Err(e) => panic!("sans : {e}"),
    };
    assert_eq!(without.description(), None);
}
