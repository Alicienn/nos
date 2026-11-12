//! Propriétés (WP210T, `proptest`) de l'évaluation XPath de `nos_data::xpath`.
//!
//! Les modules YANG sont ceux de `xpath.rs` (recopiés : un fichier de test ne partage rien avec un
//! autre). Les arbres ont de 0 à 6 entrées d'interface (jusqu'à une quarantaine de nœuds) et de 0 à
//! 3 entrées de `ex-yp`. Un cas qui échoue se recopie en test d'exemple dans `xpath.rs`
//! (`failure_persistence: None`).

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::erreurs::ErreurXPath;
use nos_data::xpath::{ContexteXPath, Expression, LimitesXPath, Prefixes, ValeurXPath};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const EX_XP: &str = r#"
module ex-xp {
  yang-version 1.1; namespace "urn:example:xp"; prefix xp;
  identity lien;
  identity ethernet { base lien; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf desc { type string; }
      leaf-list tag { type string; }
    }
  }
  container vide { leaf v { type string; } }
}
"#;

const EX_YP: &str = r#"
module ex-yp {
  yang-version 1.1; namespace "urn:example:yp"; prefix yp;
  container interfaces {
    leaf z { type string; }
    list interface { key name; leaf name { type string; } }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn schema() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let mut b = ConstructeurContexte::nouveau();
        for m in [EX_XP, EX_YP] {
            b = reussi(
                b.ajouter_module_texte(m, FormatSource::Yang),
                "module de test",
            );
        }
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn prefixes() -> Prefixes {
    Prefixes::nouveau()
        .avec("xp", "ex-xp")
        .avec("yp", "ex-yp")
        .avec_module_courant("ex-xp")
}

fn norm(a: &ArbreDonnees, texte: &str) -> CheminDonnees {
    let brut = reussi(CheminDonnees::analyser(texte), texte);
    reussi(brut.resoudre(a.schema()), texte).0
}

fn txt(a: &mut ArbreDonnees, chemin: &str, texte: &str) {
    reussi(a.definir_texte(&norm(a, chemin), texte), chemin);
}

fn cree(a: &mut ArbreDonnees, chemin: &str) {
    reussi(a.creer(&norm(a, chemin)), chemin);
}

/// Une entrée d'interface engendrée.
#[derive(Debug, Clone)]
struct Entree {
    nom: u8,
    mtu: Option<u16>,
    enabled: Option<bool>,
    desc: Option<String>,
    tags: Vec<u8>,
}

/// Plan d'un arbre : entrées d'interface et entrées de `ex-yp`.
#[derive(Debug, Clone)]
struct Plan {
    entrees: Vec<Entree>,
    autres: Vec<u8>,
    z: Option<String>,
}

fn entree() -> impl Strategy<Value = Entree> {
    (
        0u8..8,
        proptest::option::of(0u16..3000),
        proptest::option::of(any::<bool>()),
        proptest::option::of("[a-z ]{0,6}"),
        proptest::collection::vec(0u8..5, 0..3),
    )
        .prop_map(|(nom, mtu, enabled, desc, tags)| Entree {
            nom,
            mtu,
            enabled,
            desc,
            tags,
        })
}

fn plan() -> impl Strategy<Value = Plan> {
    (
        proptest::collection::vec(entree(), 0..7),
        proptest::collection::vec(0u8..5, 0..4),
        proptest::option::of("[a-z]{0,4}"),
    )
        .prop_map(|(entrees, autres, z)| Plan { entrees, autres, z })
}

fn construire(p: &Plan) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema());
    for en in &p.entrees {
        let base = format!("/ex-xp:interfaces/interface[name='if{}']", en.nom);
        cree(&mut a, &base);
        if let Some(m) = en.mtu {
            txt(&mut a, &format!("{base}/mtu"), &m.to_string());
        }
        if let Some(b) = en.enabled {
            txt(&mut a, &format!("{base}/enabled"), &b.to_string());
        }
        if let Some(d) = &en.desc {
            txt(&mut a, &format!("{base}/desc"), d);
        }
        for t in &en.tags {
            txt(&mut a, &format!("{base}/tag[.='t{t}']"), &format!("t{t}"));
        }
    }
    for n in &p.autres {
        cree(&mut a, &format!("/ex-yp:interfaces/interface[name='y{n}']"));
    }
    if let Some(z) = &p.z {
        txt(&mut a, "/ex-yp:interfaces/z", z);
    }
    a
}

fn racine(a: &ArbreDonnees) -> ContexteXPath<'_> {
    ContexteXPath::nouveau(a, &CheminDonnees::racine())
}

/// Préfixe XPath d'un nom de module de test.
fn prefixe_de(module: &str) -> &'static str {
    if module == "ex-yp" { "yp" } else { "xp" }
}

/// Écrit un chemin normalisé comme une expression XPath absolue.
fn chemin_en_xpath(c: &CheminDonnees) -> String {
    let mut s = String::new();
    for Etape {
        module,
        nom,
        predicat,
    } in c.etapes()
    {
        s.push('/');
        let prefixe = prefixe_de(module.as_deref().unwrap_or("ex-xp"));
        s.push_str(&format!("{prefixe}:{nom}"));
        match predicat {
            Predicat::Aucun => {}
            Predicat::Cles(cles) => {
                for (k, v) in cles {
                    s.push_str(&format!("[{prefixe}:{k}='{v}']"));
                }
            }
            Predicat::Valeur(v) => s.push_str(&format!("[.='{v}']")),
        }
    }
    s
}

/// Expressions de la batterie : toutes rendent des ensembles de nœuds.
const ENSEMBLES: [&str; 16] = [
    "//*",
    "//xp:interface",
    "//xp:interface/xp:name",
    "//xp:mtu | //xp:enabled",
    "//xp:name | //xp:mtu | //xp:tag",
    "/xp:interfaces/xp:interface[xp:mtu > 1000]",
    "//xp:interface[position() > 1]",
    "//xp:name/ancestor::*",
    "//xp:mtu/following::*",
    "//xp:mtu/preceding::*",
    "//xp:interface/following-sibling::*",
    "//xp:interface/preceding-sibling::xp:interface",
    "//xp:tag/..",
    "//xp:interface/descendant-or-self::*",
    "/xp:interfaces/xp:interface/xp:tag[. = 't1']",
    "//xp:name[. = //xp:desc]",
];

fn ensemble() -> impl Strategy<Value = &'static str> {
    proptest::sample::select(ENSEMBLES.to_vec())
}

fn rendu(a: &ArbreDonnees, texte: &str) -> String {
    let c = racine(a);
    let r = Expression::analyser(texte, &prefixes()).and_then(|x| x.evaluer(&c));
    format!("{r:?}")
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: RFC7950-6.4-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_chemin_absolu_retrouve_le_noeud(p in plan()) {
        let a = construire(&p);
        let c = racine(&a);
        for (chemin, _) in a.parcourir() {
            let texte = chemin_en_xpath(&chemin);
            let x = reussi(Expression::analyser(&texte, &prefixes()), &texte);
            let n = reussi(x.evaluer_noeuds(&c), &texte);
            prop_assert_eq!(n, vec![chemin.clone()], "chemin {}", texte);
        }
    }

    // exigence: RFC7950-6.4-SHOULD-1, BRIEF-TEST-2
    #[test]
    fn prop_evaluation_deterministe(p in plan(), t in ensemble(), v in 0u16..3000) {
        let a = construire(&p);
        let c = racine(&a).avec_variable("v", ValeurXPath::Nombre(f64::from(v)));
        let expressions = [
            t.to_owned(),
            format!("count({t})"),
            format!("string({t})"),
            format!("sum({t}) > $v"),
            format!("boolean({t})"),
        ];
        for texte in &expressions {
            let x1 = Expression::analyser(texte, &prefixes());
            let x2 = Expression::analyser(texte, &prefixes());
            prop_assert_eq!(&x1, &x2, "deux compilations de {}", texte);
            if let (Ok(x), Ok(y)) = (x1, x2) {
                let r1 = format!("{:?}", x.evaluer(&c));
                let r2 = format!("{:?}", x.evaluer(&c));
                let r3 = format!("{:?}", y.evaluer(&c));
                prop_assert_eq!(&r1, &r2, "deux évaluations de {}", texte);
                prop_assert_eq!(&r1, &r3, "deux compilations de {}", texte);
            }
        }
    }

    // exigence: RFC7950-6.4-SHOULD-1, BRIEF-TEST-2
    #[test]
    fn prop_ensemble_ordre_du_document_sans_doublon(p in plan(), t in ensemble()) {
        let a = construire(&p);
        let c = racine(&a);
        let x = reussi(Expression::analyser(t, &prefixes()), t);
        let n = reussi(x.evaluer_noeuds(&c), t);
        // Position de chaque nœud de l'arbre dans l'ordre de `parcourir`.
        let position: std::collections::HashMap<CheminDonnees, usize> = a
            .parcourir()
            .enumerate()
            .map(|(i, (chemin, _))| (chemin, i))
            .collect();
        let mut vus = HashSet::new();
        for chemin in &n {
            prop_assert!(vus.insert(chemin.clone()), "doublon {} dans {}", chemin, t);
        }
        // Les nœuds qui ne sont pas dans l'arbre (racine, conteneurs sans `presence` vides) n'ont
        // pas de position : les autres sont strictement croissants.
        let positions: Vec<usize> = n.iter().filter_map(|chemin| position.get(chemin).copied()).collect();
        for w in positions.windows(2) {
            prop_assert!(w[0] < w[1], "ordre du document violé dans {} : {:?}", t, n);
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-TEST-2
    #[test]
    fn prop_aucune_panique_expression_quelconque(p in plan(), texte in expression_xpath()) {
        let a = construire(&p);
        let limites = LimitesXPath { etapes: 200_000, ..LimitesXPath::default() };
        let c = racine(&a).avec_variable("v", ValeurXPath::Nombre(3.0)).avec_limites(limites);
        match Expression::analyser(&texte, &prefixes()) {
            Ok(x) => {
                let r = x.evaluer(&c);
                prop_assert!(
                    matches!(
                        r,
                        Ok(_)
                            | Err(
                                ErreurXPath::FonctionInconnue { .. }
                                    | ErreurXPath::VariableAbsente { .. }
                                    | ErreurXPath::Type { .. }
                                    | ErreurXPath::LimiteDepassee { .. }
                            )
                    ),
                    "erreur d'évaluation inattendue pour {} : {:?}", texte, r
                );
            }
            Err(e) => {
                prop_assert!(
                    matches!(
                        e,
                        ErreurXPath::Syntaxe { .. }
                            | ErreurXPath::PrefixeInconnu { .. }
                            | ErreurXPath::LimiteDepassee { .. }
                    ),
                    "erreur d'analyse inattendue pour {} : {:?}", texte, e
                );
            }
        }
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_union_commutative_en_ensemble(p in plan(), x in ensemble(), y in ensemble()) {
        let a = construire(&p);
        let ab = rendu(&a, &format!("({x}) | ({y})"));
        let ba = rendu(&a, &format!("({y}) | ({x})"));
        prop_assert_eq!(ab, ba, "{} | {}", x, y);
        // Une union avec soi-même ne change rien.
        let xx = rendu(&a, &format!("({x}) | ({x})"));
        prop_assert_eq!(xx, rendu(&a, x), "{}", x);
    }

    // exigence: NSO-TEMPLATE-FONCTION-01, BRIEF-TEST-2
    #[test]
    fn prop_string_nombre_coherents(entier in -1_000_000i64..1_000_000, huitiemes in -80_000i64..80_000, s in "[a-z ]{0,6}") {
        let a = ArbreDonnees::nouveau(schema());
        let n = (entier as f64) + (huitiemes as f64) / 8.0;
        let c = racine(&a)
            .avec_variable("n", ValeurXPath::Nombre(n))
            .avec_variable("s", ValeurXPath::Chaine(s.clone()));
        let x = reussi(Expression::analyser("number(string($n))", &prefixes()), "number(string)");
        let r = reussi(x.evaluer(&c), "number(string)");
        prop_assert_eq!(r, ValeurXPath::Nombre(n));
        // `boolean(string(x))` est vrai si et seulement si `x` est non vide.
        let b = reussi(Expression::analyser("boolean(string($s))", &prefixes()), "boolean(string)");
        prop_assert_eq!(reussi(b.evaluer(&c), "boolean(string)"), ValeurXPath::Booleen(!s.is_empty()));
        prop_assert_eq!(ValeurXPath::Chaine(s.clone()).en_booleen(), !s.is_empty());
        // Les formes de chaîne propres de `NaN` et des infinis.
        let nan = reussi(Expression::analyser("string(0 div 0)", &prefixes()), "nan");
        prop_assert_eq!(reussi(nan.evaluer(&c), "nan"), ValeurXPath::Chaine("NaN".to_owned()));
        let inf = reussi(Expression::analyser("string($n div 0)", &prefixes()), "inf");
        let attendu = if n > 0.0 { "Infinity" } else if n < 0.0 { "-Infinity" } else { "NaN" };
        prop_assert_eq!(reussi(inf.evaluer(&c), "inf"), ValeurXPath::Chaine(attendu.to_owned()));
    }
}

/// Grammaire XPath bornée : chemins, prédicats, opérateurs, fonctions connues et inconnues,
/// variables (définie `$v` et absente `$w`), littéraux.
fn expression_xpath() -> impl Strategy<Value = String> {
    let feuille = prop_oneof![
        Just("1".to_owned()),
        Just("0 div 0".to_owned()),
        Just("'a'".to_owned()),
        Just("''".to_owned()),
        Just("$v".to_owned()),
        Just("$w".to_owned()),
        Just("true()".to_owned()),
        Just("/".to_owned()),
        Just(".".to_owned()),
        Just("..".to_owned()),
        Just("//*".to_owned()),
        Just("//xp:interface".to_owned()),
        Just("/xp:interfaces/xp:interface[1]/xp:mtu".to_owned()),
        Just("/yp:interfaces/yp:interface".to_owned()),
        Just("xp:interface/xp:tag".to_owned()),
        Just("ancestor::*".to_owned()),
        Just("following::xp:name".to_owned()),
        Just("@x".to_owned()),
        Just("/zz:a".to_owned()),
        Just("[".to_owned()),
    ];
    feuille.prop_recursive(4, 24, 3, |interne| {
        prop_oneof![
            (
                interne.clone(),
                proptest::sample::select(vec![
                    "+", "-", "*", "div", "mod", "=", "!=", "<", "<=", ">", ">=", "and", "or", "|"
                ]),
                interne.clone()
            )
                .prop_map(|(a, o, b)| format!("({a}) {o} ({b})")),
            (
                proptest::sample::select(vec![
                    "count",
                    "string",
                    "number",
                    "boolean",
                    "not",
                    "sum",
                    "name",
                    "local-name",
                    "string-length",
                    "normalize-space",
                    "floor",
                    "deref",
                    "enum-value",
                    "inconnue",
                    "current",
                    "last",
                    "position",
                    "true"
                ]),
                interne.clone()
            )
                .prop_map(|(f, a)| format!("{f}({a})")),
            (
                proptest::sample::select(vec![
                    "concat",
                    "contains",
                    "starts-with",
                    "substring-before",
                    "substring-after",
                    "re-match",
                    "derived-from",
                    "bit-is-set",
                    "translate",
                    "substring"
                ]),
                interne.clone(),
                interne.clone()
            )
                .prop_map(|(f, a, b)| format!("{f}({a}, {b})")),
            (interne.clone(), interne.clone()).prop_map(|(a, b)| format!("({a})[{b}]")),
            interne.clone().prop_map(|a| format!("-({a})")),
            interne.prop_map(|a| format!("//*[{a}]")),
        ]
    })
}
