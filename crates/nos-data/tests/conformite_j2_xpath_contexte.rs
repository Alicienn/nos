//! Conformité J2 : nœud de contexte de départ d'une évaluation XPath (`NSO-TEMPLATE-CONTEXT-01`).
//!
//! Le nœud de contexte de départ est celui qu'on donne à `XPathContext::new` (l'instance, ou le
//! nœud donné à l'appel d'API) : `.`, `current()` et les chemins relatifs partent de lui. La racine
//! distincte du contexte (`set-root-node`) relève du moteur de templates (J3), pas de cette crate.

use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::xpath::{XPathContext, Expression, Prefixes, XPathValue};
use nos_yang::context::{ContextBuilder, FormatSource};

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

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    r.unwrap_or_else(|e| panic!("{what} : {e:?}"))
}

fn tree() -> DataTree {
    let b = ok(
        ContextBuilder::new().add_module_text(MODULE, FormatSource::Yang),
        "module",
    );
    let mut a = DataTree::new(Arc::new(ok(b.compile(), "schéma")));
    for (name, vlan) in [("s1", "100"), ("s2", "200")] {
        let base = format!("/ex-ctx:services/service[nom='{name}']");
        let path = ok(DataPath::parse(&format!("{base}/vlan")), "chemin");
        let path = ok(path.resolve(a.schema()), "résolution").0;
        ok(a.define_text(&path, vlan), "valeur");
    }
    a
}

fn instance(a: &DataTree, name: &str) -> DataPath {
    let raw = ok(
        DataPath::parse(&format!("/ex-ctx:services/service[nom='{name}']")),
        "chemin de l'instance",
    );
    ok(raw.resolve(a.schema()), "résolution").0
}

fn evaluate(a: &DataTree, departure: &DataPath, text: &str) -> XPathValue {
    let p = Prefixes::new()
        .with("cx", "ex-ctx")
        .with_current_module("ex-ctx");
    let c = XPathContext::new(a, departure);
    ok(
        ok(Expression::parse(text, &p), text).evaluate(&c),
        text,
    )
}

fn chain(a: &DataTree, departure: &DataPath, text: &str) -> String {
    match evaluate(a, departure, text) {
        XPathValue::Chain(s) => s,
        other => panic!("{text} : chaîne attendue, reçu {other:?}"),
    }
}

fn nodes(a: &DataTree, departure: &DataPath, text: &str) -> Vec<String> {
    match evaluate(a, departure, text) {
        XPathValue::Nodes(n) => n.iter().map(ToString::to_string).collect(),
        other => panic!("{text} : ensemble de nœuds attendu, reçu {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-01
#[test]
fn start_context_is_given_node() {
    let a = tree();
    for (name, vlan) in [("s1", "100"), ("s2", "200")] {
        let departure = instance(&a, name);
        // Le nœud de contexte de départ est l'instance donnée à l'appel.
        assert_eq!(
            nodes(&a, &departure, "."),
            vec![departure.to_string()],
            "« . » désigne le nœud donné ({name})"
        );
        assert_eq!(
            nodes(&a, &departure, "current()"),
            vec![departure.to_string()],
            "current() désigne le nœud donné ({name})"
        );
        // Un chemin relatif part de ce nœud : il lit les feuilles de cette instance, pas d'une autre.
        assert_eq!(chain(&a, &departure, "string(nom)"), name);
        assert_eq!(chain(&a, &departure, "string(vlan)"), vlan);
    }
}
