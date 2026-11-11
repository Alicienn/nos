//! Tests d'acceptation verrouillés (WP224T) : texte des `must`, `when`, `unique`, tables de
//! préfixes et motifs exposés par le schéma.
//!
//! Les modèles YANG sont écrits dans ce fichier (chaînes) : `ex-lib` et `ex-autre` (deux
//! modules qui définissent chacun une feuille `valeur`), `ex-ex` (les contraintes), `ex-ey`
//! (autre préfixe ; importe `ex-ex` et `ex-autre`, utilise ses `grouping`, l'augmente) et
//! `ex-dev` (déviations de `ex-ex`).

use std::sync::OnceLock;

use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use nos_yang::schema::{ConditionWhen, ContrainteXPath, NoeudSchema};

const EX_LIB: &str = r##"
module ex-lib {
  yang-version 1.1;
  namespace "urn:ex:lib";
  prefix lib;
  leaf valeur { type uint32; }
}
"##;

const EX_AUTRE: &str = r##"
module ex-autre {
  yang-version 1.1;
  namespace "urn:ex:autre";
  prefix aut;
  leaf valeur { type uint32; }
}
"##;

const EX_EX: &str = r##"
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

const EX_EY: &str = r##"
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

const EX_DEV: &str = r##"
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

fn construire(avec_deviation: bool) -> ContexteYang {
    let mut textes = vec![EX_LIB, EX_AUTRE, EX_EX, EX_EY];
    if avec_deviation {
        textes.push(EX_DEV);
    }
    let mut c = ConstructeurContexte::nouveau();
    for t in textes {
        c = match c.ajouter_module_texte(t, FormatSource::Yang) {
            Ok(c) => c,
            Err(e) => panic!("module de test refusé : {e}"),
        };
    }
    match c.compiler() {
        Ok(c) => c,
        Err(e) => panic!("compilation du contexte de test impossible : {e}"),
    }
}

fn ctx() -> &'static ContexteYang {
    static CTX: OnceLock<ContexteYang> = OnceLock::new();
    CTX.get_or_init(|| construire(true))
}

fn n_dans<'c>(c: &'c ContexteYang, chemin: &str) -> NoeudSchema<'c> {
    match c.noeud(chemin) {
        Ok(x) => x,
        Err(e) => panic!("nœud {chemin} introuvable : {e}"),
    }
}

fn n(chemin: &str) -> NoeudSchema<'static> {
    n_dans(ctx(), chemin)
}

fn textes(v: &[ContrainteXPath]) -> Vec<String> {
    v.iter().map(|c| c.texte.clone()).collect()
}

fn a(table: &[(String, String)], prefixe: &str, module: &str) -> bool {
    table.iter().any(|(p, m)| p == prefixe && m == module)
}

fn motif(expression: &str, inverse: bool, texte: &str) -> bool {
    match ctx().motif_correspond(expression, inverse, texte) {
        Ok(b) => b,
        Err(e) => panic!("motif {expression} refusé : {e}"),
    }
}

fn un_seul<T>(mut v: Vec<T>, quoi: &str) -> T {
    if v.len() != 1 {
        panic!("{quoi} : un élément attendu, {} trouvés", v.len());
    }
    v.remove(0)
}

// ---------------------------------------------------------------------------------------------
// must
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_must_texte_et_message() {
    // exigence: RFC7950-7.5.3-MUST-1
    let c = un_seul(n("/ex-ex:cfg/m1").contraintes_must(), "must de m1");
    assert_eq!(c.texte, "mtu >= 576");
    assert_eq!(c.message_erreur.as_deref(), Some("mtu trop petit"));
    assert_eq!(c.etiquette_application.as_deref(), Some("mtu-min"));
    assert_eq!(c.module_definition, "ex-ex");
}

#[test]
fn expr_must_plusieurs_sur_un_noeud() {
    // exigence: RFC7950-7.5.3-MUST-1
    let m = n("/ex-ex:cfg/m2").contraintes_must();
    assert_eq!(m.len(), 3);
    assert_eq!(textes(&m), ["zeta > 1", "alpha > 1", "mu > 1"]);
}

#[test]
fn expr_must_sans_message() {
    // exigence: RFC7950-7.5.3-MUST-1
    let c = un_seul(n("/ex-ex:cfg/m0").contraintes_must(), "must de m0");
    assert_eq!(c.texte, "alpha > 0");
    assert_eq!(c.message_erreur, None);
    assert_eq!(c.etiquette_application, None);
}

// ---------------------------------------------------------------------------------------------
// when
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_when_texte_feuille() {
    // exigence: RFC7950-6.4-MUST-3
    let noeud = n("/ex-ex:cfg/w/grand");
    let w: ConditionWhen = un_seul(noeud.conditions_when(), "when de grand");
    assert_eq!(w.contrainte.texte, "../mtu > 1000");
    assert!(!w.contexte_parent);
    assert!(w.noeuds_ajoutes.is_empty());
    assert_eq!(w.contrainte.message_erreur, None);
    assert_eq!(w.contrainte.etiquette_application, None);
    assert_eq!(w.contrainte.module_definition, "ex-ex");
    assert!(noeud.a_condition_when());
}

#[test]
fn expr_when_du_uses_et_de_l_augment() {
    // exigence: RFC7950-6.4-MUST-3
    let g1 = n("/ex-ex:cfg/wu/g1");
    let g2 = n("/ex-ex:cfg/wu/g2");
    let ajoutes = vec![g1.chemin_schema(), g2.chemin_schema()];
    for g in [g1, g2] {
        let w = un_seul(g.conditions_when(), "when du uses");
        assert_eq!(w.contrainte.texte, "mtu > 5");
        assert!(w.contexte_parent);
        assert_eq!(w.noeuds_ajoutes, ajoutes);
        assert!(g.a_condition_when());
    }

    let e1 = n("/ex-ex:cfg/wa/ex-ey:e1");
    let w = un_seul(e1.conditions_when(), "when de l'augment");
    assert_eq!(w.contrainte.texte, "ex:mtu > 1");
    assert!(w.contexte_parent);
    assert_eq!(w.noeuds_ajoutes, vec![e1.chemin_schema()]);
    assert_eq!(w.contrainte.module_definition, "ex-ey");
    assert!(e1.a_condition_when());
}

#[test]
fn expr_when_enfant_d_un_case() {
    // exigence: RFC7950-6.4-MUST-3
    let ca = n("/ex-ex:cfg/ch/ca");
    let cb = n("/ex-ex:cfg/ch/cb");
    let ajoutes = vec![ca.chemin_schema(), cb.chemin_schema()];
    for f in [ca, cb] {
        let w = un_seul(f.conditions_when(), "when du case");
        assert_eq!(w.contrainte.texte, "mtu > 1");
        assert!(w.contexte_parent);
        assert_eq!(w.noeuds_ajoutes, ajoutes);
    }
    // L'autre cas n'a pas de `when`.
    let cc = n("/ex-ex:cfg/ch/cc");
    assert!(cc.conditions_when().is_empty());
    assert!(!cc.a_condition_when());

    // Le `when` d'un `choice` est porté par les nœuds de ses cas.
    let da = n("/ex-ex:cfg/ch/da");
    let db1 = n("/ex-ex:cfg/ch/db1");
    let du_choix = vec![da.chemin_schema(), db1.chemin_schema()];
    for f in [da, db1] {
        let w = un_seul(f.conditions_when(), "when du choice");
        assert_eq!(w.contrainte.texte, "mtu > 2");
        assert!(w.contexte_parent);
        assert_eq!(w.noeuds_ajoutes, du_choix);
    }
}

#[test]
fn expr_when_de_l_ancetre_non_compte() {
    // exigence: RFC7950-6.4-MUST-3
    let conteneur = n("/ex-ex:cfg/anc");
    assert_eq!(conteneur.conditions_when().len(), 1);
    let feuille = n("/ex-ex:cfg/anc/f");
    assert!(feuille.conditions_when().is_empty());
    assert!(!feuille.a_condition_when());
}

// ---------------------------------------------------------------------------------------------
// unique
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_unique_deux_feuilles() {
    // exigence: RFC7950-7.8.3-MUST-1
    let clauses = n("/ex-ex:cfg/serveur").clauses_unique();
    assert_eq!(clauses, vec![vec!["serial".to_owned(), "site".to_owned()]]);
}

#[test]
fn expr_unique_plusieurs_clauses() {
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
fn expr_prefixes_du_module_d_origine() {
    // exigence: RFC7950-6.4-MUST-2
    // `p` vient d'un `grouping` de ex-ex, utilisé par ex-ey qui déclare `x` pour ex-autre.
    let c = un_seul(n("/ex-ey:util/p").contraintes_must(), "must de p");
    assert_eq!(c.texte, "/x:valeur > 0");
    assert_eq!(c.module_definition, "ex-ex");
    assert!(a(&c.prefixes, "x", "ex-lib"));
    assert!(a(&c.prefixes, "xx", "ex-ex"));
    assert!(!a(&c.prefixes, "x", "ex-autre"));
    assert!(c.prefixes.iter().all(|(p, _)| p != "ey" && p != "ex"));
}

#[test]
fn expr_prefixes_des_imports() {
    // exigence: RFC7950-6.4-MUST-2
    let c = un_seul(n("/ex-ey:util/imp").contraintes_must(), "must de imp");
    assert_eq!(c.texte, "/ex:valeur-ex > 0");
    assert_eq!(c.module_definition, "ex-ey");
    assert!(a(&c.prefixes, "ex", "ex-ex"));
    assert!(a(&c.prefixes, "ey", "ex-ey"));
    assert!(a(&c.prefixes, "x", "ex-autre"));
}

#[test]
fn expr_noeud_sans_contrainte() {
    // exigence: RFC7950-7.5.3-MUST-1
    for chemin in ["/ex-ex:cfg/nu", "/ex-ex:cfg/nu/rien"] {
        let x = n(chemin);
        assert!(x.contraintes_must().is_empty());
        assert!(x.conditions_when().is_empty());
        assert!(x.clauses_unique().is_empty());
    }
}

#[test]
fn expr_deviation_ajoute_un_must() {
    // exigence: RFC7950-7.5.3-MUST-1
    let avec = ctx();
    let sans = construire(false);

    let ajoute = n_dans(avec, "/ex-ex:cfg/dv").contraintes_must();
    assert_eq!(textes(&ajoute), ["base > 0", "xx:extra > 0"]);
    assert_eq!(ajoute[1].message_erreur.as_deref(), Some("extra requis"));
    assert_eq!(ajoute[1].module_definition, "ex-dev");
    assert_eq!(
        textes(&n_dans(&sans, "/ex-ex:cfg/dv").contraintes_must()),
        ["base > 0"]
    );

    // `delete must` retire la contrainte.
    assert_eq!(
        textes(&n_dans(avec, "/ex-ex:cfg/dv2").contraintes_must()),
        ["extra > 0"]
    );
    assert_eq!(
        textes(&n_dans(&sans, "/ex-ex:cfg/dv2").contraintes_must()),
        ["base > 0", "extra > 0"]
    );
}

#[test]
fn expr_ordre_de_declaration() {
    // exigence: RFC7950-7.5.3-MUST-1
    for _ in 0..10 {
        let c = construire(false);
        let m = n_dans(&c, "/ex-ex:cfg/m2").contraintes_must();
        assert_eq!(textes(&m), ["zeta > 1", "alpha > 1", "mu > 1"]);
        let u = n_dans(&c, "/ex-ex:cfg/multi").clauses_unique();
        assert_eq!(u, vec![vec!["c".to_owned()], vec!["a/b".to_owned()]]);
    }
}

#[test]
fn expr_module_de_definition() {
    // exigence: RFC7950-6.4-MUST-2
    // Le nœud est dans ex-ey (c'est lui qui fait le `uses`) ; l'expression est écrite dans ex-ex.
    let p = n("/ex-ey:util/p");
    assert_eq!(p.module(), "ex-ey");
    let c = un_seul(p.contraintes_must(), "must de p");
    assert_eq!(c.module_definition, "ex-ex");

    // Contrainte venue d'un `augment` d'ex-ey sur un nœud d'ex-ex : écrite dans ex-ey.
    let e1 = n("/ex-ex:cfg/wa/ex-ey:e1");
    let m = un_seul(e1.contraintes_must(), "must de e1");
    assert_eq!(m.texte, "../ex:mtu > 2");
    assert_eq!(m.module_definition, "ex-ey");
    assert!(a(&m.prefixes, "ex", "ex-ex"));
}

#[test]
fn expr_leafref_non_regression() {
    // exigence: RFC7950-6.4-MUST-2
    let lr = n("/ex-ex:cfg/w/lr");
    let t = match lr.type_feuille() {
        Some(t) => t,
        None => panic!("lr n'a pas de type"),
    };
    assert_eq!(t.chemin_leafref().as_deref(), Some("../mtu"));
    assert_eq!(t.cible_leafref(), Some(n("/ex-ex:cfg/w/mtu")));
    // Le nouvel accesseur ne change pas les deux précédents.
    assert_eq!(t.contexte_leafref().map(|c| c.0), Some("ex-ex".to_owned()));
}

#[test]
fn expr_contexte_leafref() {
    // exigence: RFC7950-6.4-MUST-2
    let type_de = |chemin: &str| match n(chemin).type_feuille() {
        Some(t) => t,
        None => panic!("{chemin} n'a pas de type"),
    };

    // Écrit dans un `grouping` de ex-ex, utilisé par ex-ey : préfixes du module d'origine.
    let t = type_de("/ex-ey:util/r");
    assert_eq!(t.chemin_leafref().as_deref(), Some("/x:valeur"));
    let (module, table) = match t.contexte_leafref() {
        Some(x) => x,
        None => panic!("contexte du leafref absent"),
    };
    assert_eq!(module, "ex-ex");
    assert!(a(&table, "x", "ex-lib"));
    assert!(a(&table, "xx", "ex-ex"));
    assert!(!a(&table, "x", "ex-autre"));

    // Écrit dans ex-ey lui-même.
    let (module, table) = match type_de("/ex-ey:util/propre").contexte_leafref() {
        Some(x) => x,
        None => panic!("contexte du leafref absent"),
    };
    assert_eq!(module, "ex-ey");
    assert!(a(&table, "x", "ex-autre"));
    assert!(a(&table, "ey", "ex-ey"));

    // Pas un `leafref`.
    assert_eq!(type_de("/ex-ex:cfg/m1/mtu").contexte_leafref(), None);
}

#[test]
fn expr_a_condition_when_coherent() {
    // exigence: RFC7950-6.4-MUST-3
    fn visite(x: NoeudSchema<'_>, vus: &mut usize, avec_when: &mut usize) {
        *vus += 1;
        let non_vide = !x.conditions_when().is_empty();
        assert_eq!(x.a_condition_when(), non_vide, "{}", x.chemin_schema());
        if non_vide {
            *avec_when += 1;
        }
        for e in x.enfants() {
            visite(e, vus, avec_when);
        }
    }
    let (mut vus, mut avec_when) = (0, 0);
    for r in ctx().racines() {
        visite(r, &mut vus, &mut avec_when);
    }
    assert!(vus > 30);
    assert!(avec_when >= 8);
}

#[test]
fn expr_texte_unicode_et_guillemets() {
    // exigence: BRIEF-TEST-7
    let m = n("/ex-ex:cfg/uni").contraintes_must();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].texte.as_bytes(), r#"v = "é€" or v = "x""#.as_bytes());
    assert_eq!(m[1].texte.as_bytes(), r#"v = 'é€' or v = '"'"#.as_bytes());
}

// ---------------------------------------------------------------------------------------------
// Motifs
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_motif_correspond_ancre() {
    // exigence: RFC7950-6.4-MUST-3
    assert!(motif("eth[0-9]", false, "eth0"));
    assert!(!motif("eth[0-9]", false, "xeth0"));
    assert!(!motif("eth[0-9]", false, "eth0x"));
}

#[test]
fn expr_motif_inverse() {
    // exigence: RFC7950-6.4-MUST-3
    assert!(!motif("eth[0-9]", true, "eth0"));
    assert!(motif("eth[0-9]", true, "xeth0"));
}

#[test]
fn expr_motif_invalide() {
    // exigence: BRIEF-TEST-7
    assert!(ctx().motif_correspond("[", false, "a").is_err());
    assert!(ctx().motif_correspond("[", true, "a").is_err());
}

// ---------------------------------------------------------------------------------------------
// Concurrence
// ---------------------------------------------------------------------------------------------

#[test]
fn expr_lecture_concurrente() {
    // exigence: BRIEF-TEST-7
    let attendu_must = n("/ex-ex:cfg/m1").contraintes_must();
    let attendu_when = n("/ex-ex:cfg/w/grand").conditions_when();
    let attendu_unique = n("/ex-ex:cfg/multi").clauses_unique();
    assert_eq!(attendu_must.len(), 1);
    assert_eq!(attendu_when.len(), 1);
    assert_eq!(attendu_unique.len(), 2);

    std::thread::scope(|s| {
        let mut fils = Vec::new();
        for _ in 0..8 {
            fils.push(s.spawn(|| {
                for _ in 0..1000 {
                    assert_eq!(n("/ex-ex:cfg/m1").contraintes_must(), attendu_must);
                    assert_eq!(n("/ex-ex:cfg/w/grand").conditions_when(), attendu_when);
                    assert_eq!(n("/ex-ex:cfg/multi").clauses_unique(), attendu_unique);
                }
            }));
        }
        for f in fils {
            assert!(f.join().is_ok(), "un fil de lecture a paniqué");
        }
    });
}
