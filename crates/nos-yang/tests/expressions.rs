//! Tests d'acceptation verrouillés (WP224T) : texte des `must`, `when`, `unique`, tables de
//! préfixes et motifs exposés par le schéma.
//!
//! Les modèles YANG sont écrits dans ce fichier (chaînes) : `example-lib` et `example-other` (deux
//! modules qui définissent chacun une feuille `value`), `example-example` (les contraintes), `example-ey`
//! (autre préfixe ; importe `example-example` et `example-other`, utilise ses `grouping`, l'augmente) et
//! `example-dev` (déviations de `example-example`).

use std::sync::OnceLock;

use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use nos_yang::schema::{ConditionWhen, XPathConstraint, NodeSchema};

const EXAMPLE_LIBRARY: &str = r##"
module ex-lib {
  yang-version 1.1;
  namespace "urn:ex:lib";
  prefix lib;
  leaf valeur { type uint32; }
}
"##;

const EXAMPLE_OTHER: &str = r##"
module ex-autre {
  yang-version 1.1;
  namespace "urn:ex:autre";
  prefix aut;
  leaf valeur { type uint32; }
}
"##;

const EXAMPLE_EXAMPLE: &str = r##"
module ex-ex {
  yang-version 1.1;
  namespace "urn:ex:ex";
  prefix xx;
  import ex-lib { prefix x; }

  leaf valeur-ex { type uint32; }

  grouping g-pref {
    leaf p { type uint32; must "/x:valeur > 0"; }
  }
  grouping g-ref {
    leaf r { type leafref { path "/x:valeur"; } }
  }
  grouping g-when {
    leaf g1 { type string; }
    leaf g2 { type string; }
  }

  container cfg {
    container m1 {
      leaf mtu { type uint32; }
      must "mtu >= 576" {
        error-message "mtu trop petit";
        error-app-tag "mtu-min";
      }
    }
    container m2 {
      leaf zeta { type uint32; }
      leaf alpha { type uint32; }
      leaf mu { type uint32; }
      must "zeta > 1";
      must "alpha > 1";
      must "mu > 1";
    }
    container m0 {
      leaf alpha { type uint32; }
      must "alpha > 0";
    }
    container nu {
      leaf rien { type string; }
    }
    container w {
      leaf mtu { type uint32; }
      leaf grand { type string; when "../mtu > 1000"; }
      leaf lr { type leafref { path "../mtu"; } }
    }
    container anc {
      when "../w/mtu > 1";
      leaf f { type string; }
    }
    container wu {
      leaf mtu { type uint32; }
      uses g-when { when "mtu > 5"; }
    }
    container wa {
      leaf mtu { type uint32; }
    }
    container ch {
      leaf mtu { type uint32; }
      choice sel {
        when "mtu > 2";
        case ca1 { leaf da { type string; } }
        case ca2 { leaf db1 { type string; } }
      }
      choice sel2 {
        case c1 {
          when "mtu > 1";
          leaf ca { type string; }
          leaf cb { type string; }
        }
        case c2 {
          leaf cc { type string; }
        }
      }
    }
    list serveur {
      key nom;
      leaf nom { type string; }
      leaf serial { type string; }
      leaf site { type string; }
      unique "serial site";
    }
    list multi {
      key nom;
      leaf nom { type string; }
      leaf c { type string; }
      container a { leaf b { type string; } }
      unique "c";
      unique "a/b";
    }
    container dv {
      leaf base { type uint32; }
      leaf extra { type uint32; }
      must "base > 0";
    }
    container dv2 {
      leaf base { type uint32; }
      leaf extra { type uint32; }
      must "base > 0";
      must "extra > 0";
    }
    container uni {
      leaf v { type string; }
      must 'v = "é€" or v = "x"';
      must "v = 'é€' or v = '\"'";
    }
  }
}
"##;

const EXAMPLE_EY: &str = r##"
module ex-ey {
  yang-version 1.1;
  namespace "urn:ex:ey";
  prefix ey;
  import ex-ex { prefix ex; }
  import ex-autre { prefix x; }

  container util {
    uses ex:g-pref;
    uses ex:g-ref;
    leaf propre { type leafref { path "/x:valeur"; } }
    leaf imp { type uint32; must "/ex:valeur-ex > 0"; }
  }

  augment "/ex:cfg/ex:wa" {
    when "ex:mtu > 1";
    leaf e1 { type uint32; must "../ex:mtu > 2"; }
  }
}
"##;

const EXAMPLE_DEV: &str = r##"
module ex-dev {
  yang-version 1.1;
  namespace "urn:ex:dev";
  prefix dev;
  import ex-ex { prefix xx; }

  deviation "/xx:cfg/xx:dv" {
    deviate add {
      must "xx:extra > 0" { error-message "extra requis"; }
    }
  }
  deviation "/xx:cfg/xx:dv2" {
    deviate delete { must "base > 0"; }
  }
}
"##;

fn build(with_deviation: bool) -> YangContext {
    let mut texts = vec![EXAMPLE_LIBRARY, EXAMPLE_OTHER, EXAMPLE_EXAMPLE, EXAMPLE_EY];
    if with_deviation {
        texts.push(EXAMPLE_DEV);
    }
    let mut c = ContextBuilder::new();
    for t in texts {
        c = match c.add_module_text(t, FormatSource::Yang) {
            Ok(c) => c,
            Err(e) => panic!("module de test refusé : {e}"),
        };
    }
    match c.compile() {
        Ok(c) => c,
        Err(e) => panic!("compilation du contexte de test impossible : {e}"),
    }
}

fn ctx() -> &'static YangContext {
    static CTX: OnceLock<YangContext> = OnceLock::new();
    CTX.get_or_init(|| build(true))
}

fn n_in<'c>(c: &'c YangContext, path: &str) -> NodeSchema<'c> {
    match c.node(path) {
        Ok(x) => x,
        Err(e) => panic!("nœud {path} introuvable : {e}"),
    }
}

fn n(path: &str) -> NodeSchema<'static> {
    n_in(ctx(), path)
}

fn texts(v: &[XPathConstraint]) -> Vec<String> {
    v.iter().map(|c| c.text.clone()).collect()
}

fn a(table: &[(String, String)], path_prefix: &str, module: &str) -> bool {
    table.iter().any(|(p, m)| p == path_prefix && m == module)
}

fn pattern(expression: &str, inverse: bool, text: &str) -> bool {
    match ctx().pattern_matches(expression, inverse, text) {
        Ok(b) => b,
        Err(e) => panic!("motif {expression} refusé : {e}"),
    }
}

fn single<T>(mut v: Vec<T>, what: &str) -> T {
    if v.len() != 1 {
        panic!("{what} : un élément attendu, {} trouvés", v.len());
    }
    v.remove(0)
}

// ---------------------------------------------------------------------------------------------
// must
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_must_text_and_message() {
    // exigence: RFC7950-7.5.3-MUST-1
    let c = single(n("/ex-ex:cfg/m1").must_constraints(), "must de m1");
    assert_eq!(c.text, "mtu >= 576");
    assert_eq!(c.error_message.as_deref(), Some("mtu trop petit"));
    assert_eq!(c.application_label.as_deref(), Some("mtu-min"));
    assert_eq!(c.module_definition, "ex-ex");
}

#[test]
fn expr_must_multiple_on_one_node() {
    // exigence: RFC7950-7.5.3-MUST-1
    let m = n("/ex-ex:cfg/m2").must_constraints();
    assert_eq!(m.len(), 3);
    assert_eq!(texts(&m), ["zeta > 1", "alpha > 1", "mu > 1"]);
}

#[test]
fn expr_must_without_message() {
    // exigence: RFC7950-7.5.3-MUST-1
    let c = single(n("/ex-ex:cfg/m0").must_constraints(), "must de m0");
    assert_eq!(c.text, "alpha > 0");
    assert_eq!(c.error_message, None);
    assert_eq!(c.application_label, None);
}

// ---------------------------------------------------------------------------------------------
// when
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_when_text_leaf() {
    // exigence: RFC7950-6.4-MUST-3
    let node = n("/ex-ex:cfg/w/grand");
    let w: ConditionWhen = single(node.conditions_when(), "when de grand");
    assert_eq!(w.constraint.text, "../mtu > 1000");
    assert!(!w.parent_context);
    assert!(w.added_nodes.is_empty());
    assert_eq!(w.constraint.error_message, None);
    assert_eq!(w.constraint.application_label, None);
    assert_eq!(w.constraint.module_definition, "ex-ex");
    assert!(node.a_condition_when());
}

#[test]
fn expr_when_of_uses_and_augment() {
    // exigence: RFC7950-6.4-MUST-3
    let g1 = n("/ex-ex:cfg/wu/g1");
    let g2 = n("/ex-ex:cfg/wu/g2");
    let added_items = vec![g1.schema_path(), g2.schema_path()];
    for g in [g1, g2] {
        let w = single(g.conditions_when(), "when du uses");
        assert_eq!(w.constraint.text, "mtu > 5");
        assert!(w.parent_context);
        assert_eq!(w.added_nodes, added_items);
        assert!(g.a_condition_when());
    }

    let e1 = n("/ex-ex:cfg/wa/ex-ey:e1");
    let w = single(e1.conditions_when(), "when de l'augment");
    assert_eq!(w.constraint.text, "ex:mtu > 1");
    assert!(w.parent_context);
    assert_eq!(w.added_nodes, vec![e1.schema_path()]);
    assert_eq!(w.constraint.module_definition, "ex-ey");
    assert!(e1.a_condition_when());
}

#[test]
fn expr_when_child_of_case() {
    // exigence: RFC7950-6.4-MUST-3
    let ca = n("/ex-ex:cfg/ch/ca");
    let cb = n("/ex-ex:cfg/ch/cb");
    let added_items = vec![ca.schema_path(), cb.schema_path()];
    for f in [ca, cb] {
        let w = single(f.conditions_when(), "when du case");
        assert_eq!(w.constraint.text, "mtu > 1");
        assert!(w.parent_context);
        assert_eq!(w.added_nodes, added_items);
    }
    // L'autre cas n'a pas de `when`.
    let cc = n("/ex-ex:cfg/ch/cc");
    assert!(cc.conditions_when().is_empty());
    assert!(!cc.a_condition_when());

    // Le `when` d'un `choice` est porté par les nœuds de ses cas.
    let dx = n("/ex-ex:cfg/ch/da");
    let db1 = n("/ex-ex:cfg/ch/db1");
    let choice = vec![dx.schema_path(), db1.schema_path()];
    for f in [dx, db1] {
        let w = single(f.conditions_when(), "when du choice");
        assert_eq!(w.constraint.text, "mtu > 2");
        assert!(w.parent_context);
        assert_eq!(w.added_nodes, choice);
    }
}

#[test]
fn expr_when_of_ancestor_not_counted() {
    // exigence: RFC7950-6.4-MUST-3
    let container = n("/ex-ex:cfg/anc");
    assert_eq!(container.conditions_when().len(), 1);
    let leaf = n("/ex-ex:cfg/anc/f");
    assert!(leaf.conditions_when().is_empty());
    assert!(!leaf.a_condition_when());
}

// ---------------------------------------------------------------------------------------------
// unique
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_unique_two_leaves() {
    // exigence: RFC7950-7.8.3-MUST-1
    let clauses = n("/ex-ex:cfg/serveur").clauses_unique();
    assert_eq!(clauses, vec![vec!["serial".to_owned(), "site".to_owned()]]);
}

#[test]
fn expr_unique_multiple_clauses() {
    // exigence: RFC7950-7.8.3-MUST-4
    let clauses = n("/ex-ex:cfg/multi").clauses_unique();
    assert_eq!(clauses.len(), 2);
    assert_eq!(clauses[0], ["c"]);
    assert_eq!(clauses[1], ["a/b"]);
}

// ---------------------------------------------------------------------------------------------
// Tables de préfixes et module de définition
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_origin_module_prefixes() {
    // exigence: RFC7950-6.4-MUST-2
    // `p` vient d'un `grouping` de ex-ex, utilisé par ex-ey qui déclare `x` pour ex-autre.
    let c = single(n("/ex-ey:util/p").must_constraints(), "must de p");
    assert_eq!(c.text, "/x:valeur > 0");
    assert_eq!(c.module_definition, "ex-ex");
    assert!(a(&c.prefixes, "x", "ex-lib"));
    assert!(a(&c.prefixes, "xx", "ex-ex"));
    assert!(!a(&c.prefixes, "x", "ex-autre"));
    assert!(c.prefixes.iter().all(|(p, _)| p != "ey" && p != "ex"));
}

#[test]
fn expr_import_prefixes() {
    // exigence: RFC7950-6.4-MUST-2
    let c = single(n("/ex-ey:util/imp").must_constraints(), "must de imp");
    assert_eq!(c.text, "/ex:valeur-ex > 0");
    assert_eq!(c.module_definition, "ex-ey");
    assert!(a(&c.prefixes, "ex", "ex-ex"));
    assert!(a(&c.prefixes, "ey", "ex-ey"));
    assert!(a(&c.prefixes, "x", "ex-autre"));
}

#[test]
fn expr_node_without_constraint() {
    // exigence: RFC7950-7.5.3-MUST-1
    for path in ["/ex-ex:cfg/nu", "/ex-ex:cfg/nu/rien"] {
        let x = n(path);
        assert!(x.must_constraints().is_empty());
        assert!(x.conditions_when().is_empty());
        assert!(x.clauses_unique().is_empty());
    }
}

#[test]
fn expr_deviation_adds_must() {
    // exigence: RFC7950-7.5.3-MUST-1
    let with = ctx();
    let without = build(false);

    let added = n_in(with, "/ex-ex:cfg/dv").must_constraints();
    assert_eq!(texts(&added), ["base > 0", "xx:extra > 0"]);
    assert_eq!(added[1].error_message.as_deref(), Some("extra requis"));
    assert_eq!(added[1].module_definition, "ex-dev");
    assert_eq!(
        texts(&n_in(&without, "/ex-ex:cfg/dv").must_constraints()),
        ["base > 0"]
    );

    // `delete must` retire la contrainte.
    assert_eq!(
        texts(&n_in(with, "/ex-ex:cfg/dv2").must_constraints()),
        ["extra > 0"]
    );
    assert_eq!(
        texts(&n_in(&without, "/ex-ex:cfg/dv2").must_constraints()),
        ["base > 0", "extra > 0"]
    );
}

#[test]
fn expr_declaration_order() {
    // exigence: RFC7950-7.5.3-MUST-1
    for _ in 0..10 {
        let c = build(false);
        let m = n_in(&c, "/ex-ex:cfg/m2").must_constraints();
        assert_eq!(texts(&m), ["zeta > 1", "alpha > 1", "mu > 1"]);
        let u = n_in(&c, "/ex-ex:cfg/multi").clauses_unique();
        assert_eq!(u, vec![vec!["c".to_owned()], vec!["a/b".to_owned()]]);
    }
}

#[test]
fn expr_definition_module() {
    // exigence: RFC7950-6.4-MUST-2
    // Le nœud est dans ex-ey (c'est lui qui fait le `uses`) ; l'expression est écrite dans ex-ex.
    let p = n("/ex-ey:util/p");
    assert_eq!(p.module(), "ex-ey");
    let c = single(p.must_constraints(), "must de p");
    assert_eq!(c.module_definition, "ex-ex");

    // Contrainte venue d'un `augment` d'ex-ey sur un nœud d'ex-ex : écrite dans ex-ey.
    let e1 = n("/ex-ex:cfg/wa/ex-ey:e1");
    let m = single(e1.must_constraints(), "must de e1");
    assert_eq!(m.text, "../ex:mtu > 2");
    assert_eq!(m.module_definition, "ex-ey");
    assert!(a(&m.prefixes, "ex", "ex-ex"));
}

#[test]
fn expr_leafref_no_regression() {
    // exigence: RFC7950-6.4-MUST-2
    let lr = n("/ex-ex:cfg/w/lr");
    let t = match lr.leaf_type() {
        Some(t) => t,
        None => panic!("lr n'a pas de type"),
    };
    assert_eq!(t.leafref_path().as_deref(), Some("../mtu"));
    assert_eq!(t.leafref_target(), Some(n("/ex-ex:cfg/w/mtu")));
    // Le nouvel accesseur ne change pas les deux précédents.
    assert_eq!(t.leafref_context().map(|c| c.0), Some("ex-ex".to_owned()));
}

#[test]
fn expr_context_leafref() {
    // exigence: RFC7950-6.4-MUST-2
    let type_of = |path: &str| match n(path).leaf_type() {
        Some(t) => t,
        None => panic!("{path} n'a pas de type"),
    };

    // Écrit dans un `grouping` de ex-ex, utilisé par ex-ey : préfixes du module d'origine.
    let t = type_of("/ex-ey:util/r");
    assert_eq!(t.leafref_path().as_deref(), Some("/x:valeur"));
    let (module, table) = match t.leafref_context() {
        Some(x) => x,
        None => panic!("contexte du leafref absent"),
    };
    assert_eq!(module, "ex-ex");
    assert!(a(&table, "x", "ex-lib"));
    assert!(a(&table, "xx", "ex-ex"));
    assert!(!a(&table, "x", "ex-autre"));

    // Écrit dans ex-ey lui-même.
    let (module, table) = match type_of("/ex-ey:util/propre").leafref_context() {
        Some(x) => x,
        None => panic!("contexte du leafref absent"),
    };
    assert_eq!(module, "ex-ey");
    assert!(a(&table, "x", "ex-autre"));
    assert!(a(&table, "ey", "ex-ey"));

    // Pas un `leafref`.
    assert_eq!(type_of("/ex-ex:cfg/m1/mtu").leafref_context(), None);
}

#[test]
fn expr_a_condition_when_coherent() {
    // exigence: RFC7950-6.4-MUST-3
    fn visit(x: NodeSchema<'_>, seen_items: &mut usize, with_when: &mut usize) {
        *seen_items += 1;
        let not_empty = !x.conditions_when().is_empty();
        assert_eq!(x.a_condition_when(), not_empty, "{}", x.schema_path());
        if not_empty {
            *with_when += 1;
        }
        for e in x.children() {
            visit(e, seen_items, with_when);
        }
    }
    let (mut seen_items, mut with_when) = (0, 0);
    for r in ctx().roots() {
        visit(r, &mut seen_items, &mut with_when);
    }
    assert!(seen_items > 30);
    assert!(with_when >= 8);
}

#[test]
fn expr_text_unicode_and_quotes() {
    // exigence: BRIEF-TEST-7
    let m = n("/ex-ex:cfg/uni").must_constraints();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].text.as_bytes(), r#"v = "é€" or v = "x""#.as_bytes());
    assert_eq!(m[1].text.as_bytes(), r#"v = 'é€' or v = '"'"#.as_bytes());
}

// ---------------------------------------------------------------------------------------------
// Motifs
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_pattern_matches_anchor() {
    // exigence: RFC7950-6.4-MUST-3
    assert!(pattern("eth[0-9]", false, "eth0"));
    assert!(!pattern("eth[0-9]", false, "xeth0"));
    assert!(!pattern("eth[0-9]", false, "eth0x"));
}

#[test]
fn expr_pattern_inverted() {
    // exigence: RFC7950-6.4-MUST-3
    assert!(!pattern("eth[0-9]", true, "eth0"));
    assert!(pattern("eth[0-9]", true, "xeth0"));
}

#[test]
fn expr_pattern_invalid() {
    // exigence: BRIEF-TEST-7
    assert!(ctx().pattern_matches("[", false, "a").is_err());
    assert!(ctx().pattern_matches("[", true, "a").is_err());
}

// ---------------------------------------------------------------------------------------------
// Concurrence
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_concurrent_read() {
    // exigence: BRIEF-TEST-7
    let expected_must = n("/ex-ex:cfg/m1").must_constraints();
    let expected_when = n("/ex-ex:cfg/w/grand").conditions_when();
    let expected_unique = n("/ex-ex:cfg/multi").clauses_unique();
    assert_eq!(expected_must.len(), 1);
    assert_eq!(expected_when.len(), 1);
    assert_eq!(expected_unique.len(), 2);

    std::thread::scope(|s| {
        let mut son = Vec::new();
        for _ in 0..8 {
            son.push(s.spawn(|| {
                for _ in 0..1000 {
                    assert_eq!(n("/ex-ex:cfg/m1").must_constraints(), expected_must);
                    assert_eq!(n("/ex-ex:cfg/w/grand").conditions_when(), expected_when);
                    assert_eq!(n("/ex-ex:cfg/multi").clauses_unique(), expected_unique);
                }
            }));
        }
        for f in son {
            assert!(f.join().is_ok(), "un fil de lecture a paniqué");
        }
    });
}
