//! Conformité J2 : nœud de contexte de départ d'une évaluation XPath (`NSO-TEMPLATE-CONTEXTE-01`).
//!
//! Le nœud de contexte de départ est celui qu'on donne à `ContexteXPath::nouveau` (l'instance, ou le
//! nœud donné à l'appel d'API) : `.`, `current()` et les chemins relatifs partent de lui. La racine
//! distincte du contexte (`set-root-node`) relève du moteur de templates (J3), pas de cette crate.

use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::xpath::{ContexteXPath, Expression, Prefixes, ValeurXPath};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const MODULE: &str = r#"
module ex-ctx {
  yang-version 1.1; namespace "urn:example:ctx"; prefix cx;
  container services {
    list service {
      key nom;
      leaf nom { type string; }
      leaf vlan { type uint16; }
    }
  }
}
"#;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    r.unwrap_or_else(|e| panic!("{quoi} : {e:?}"))
}

fn arbre() -> ArbreDonnees {
    let b = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE, FormatSource::Yang),
        "module",
    );
    let mut a = ArbreDonnees::nouveau(Arc::new(ok(b.compiler(), "schéma")));
    for (nom, vlan) in [("s1", "100"), ("s2", "200")] {
        let base = format!("/ex-ctx:services/service[nom='{nom}']");
        let chemin = ok(CheminDonnees::analyser(&format!("{base}/vlan")), "chemin");
        let chemin = ok(chemin.resoudre(a.schema()), "résolution").0;
        ok(a.definir_texte(&chemin, vlan), "valeur");
    }
    a
}

fn instance(a: &ArbreDonnees, nom: &str) -> CheminDonnees {
    let brut = ok(
        CheminDonnees::analyser(&format!("/ex-ctx:services/service[nom='{nom}']")),
        "chemin de l'instance",
    );
    ok(brut.resoudre(a.schema()), "résolution").0
}

fn evaluer(a: &ArbreDonnees, depart: &CheminDonnees, texte: &str) -> ValeurXPath {
    let p = Prefixes::nouveau()
        .avec("cx", "ex-ctx")
        .avec_module_courant("ex-ctx");
    let c = ContexteXPath::nouveau(a, depart);
    ok(
        ok(Expression::analyser(texte, &p), texte).evaluer(&c),
        texte,
    )
}

fn chaine(a: &ArbreDonnees, depart: &CheminDonnees, texte: &str) -> String {
    match evaluer(a, depart, texte) {
        ValeurXPath::Chaine(s) => s,
        autre => panic!("{texte} : chaîne attendue, reçu {autre:?}"),
    }
}

fn noeuds(a: &ArbreDonnees, depart: &CheminDonnees, texte: &str) -> Vec<String> {
    match evaluer(a, depart, texte) {
        ValeurXPath::Noeuds(n) => n.iter().map(ToString::to_string).collect(),
        autre => panic!("{texte} : ensemble de nœuds attendu, reçu {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-01
#[test]
fn contexte_de_depart_est_le_noeud_donne() {
    let a = arbre();
    for (nom, vlan) in [("s1", "100"), ("s2", "200")] {
        let depart = instance(&a, nom);
        // Le nœud de contexte de départ est l'instance donnée à l'appel.
        assert_eq!(
            noeuds(&a, &depart, "."),
            vec![depart.to_string()],
            "« . » désigne le nœud donné ({nom})"
        );
        assert_eq!(
            noeuds(&a, &depart, "current()"),
            vec![depart.to_string()],
            "current() désigne le nœud donné ({nom})"
        );
        // Un chemin relatif part de ce nœud : il lit les feuilles de cette instance, pas d'une autre.
        assert_eq!(chaine(&a, &depart, "string(nom)"), nom);
        assert_eq!(chaine(&a, &depart, "string(vlan)"), vlan);
    }
}
