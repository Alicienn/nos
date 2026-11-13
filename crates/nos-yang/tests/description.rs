//! Descriptions YANG exposées par `NoeudSchema::description` (aide et complétion de la CLI).

use std::path::Path;

use nos_yang::contexte::{ConstructeurContexte, ContexteYang};

fn contexte() -> ContexteYang {
    let dossier = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/description");
    match ConstructeurContexte::nouveau()
        .chemin_recherche(&dossier)
        .charger_module("ex-description", None)
        .and_then(|c| c.compiler())
    {
        Ok(c) => c,
        Err(e) => panic!("compilation impossible : {e}"),
    }
}

// exigence: BRIEF-TEST-2
#[test]
fn description_des_noeuds() {
    let ctx = contexte();
    let boite = match ctx.noeud("/ex-description:boite") {
        Ok(n) => n,
        Err(e) => panic!("boite : {e}"),
    };
    assert_eq!(
        boite.description(),
        Some("Une boîte de test. Deuxième phrase.")
    );
    let nom = match ctx.noeud("/ex-description:boite/nom") {
        Ok(n) => n,
        Err(e) => panic!("nom : {e}"),
    };
    assert_eq!(nom.description(), Some("Nom de la boîte."));
    let sans = match ctx.noeud("/ex-description:boite/sans") {
        Ok(n) => n,
        Err(e) => panic!("sans : {e}"),
    };
    assert_eq!(sans.description(), None);
}
