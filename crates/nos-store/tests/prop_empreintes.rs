//! Propriétés (WP212T, `proptest`) : empreintes de branche et `branches_differentes` de `nos-store`.
//!
//! Un petit modèle en mémoire (`Contenu` : interfaces, étiquettes, règles) sert à construire des
//! arbres du module de test `ex-st` dans des ordres d'insertion variés. Chaque propriété tourne
//! sur 256 cas ; l'empreinte de 256 bits ne donne pas de collision en test.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::empreintes::{EmpreinteBranche, branches_differentes, empreinte_arbre};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const EX_ST: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(EX_ST, FormatSource::Yang),
            "module de test",
        );
        Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
    }))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn racine(a: &ArbreDonnees) -> Option<EmpreinteBranche> {
    empreinte_arbre(a, &CheminDonnees::racine())
}

/// Contenu d'une config de test.
#[derive(Debug, Clone, PartialEq)]
struct Contenu {
    /// Interface -> (description, mtu).
    interfaces: BTreeMap<String, (Option<String>, Option<u16>)>,
    tags: BTreeSet<String>,
    /// Règles, dans l'ordre de l'utilisateur (liste `ordered-by user`).
    regles: Vec<String>,
}

fn contenu() -> impl Strategy<Value = Contenu> {
    (
        prop::collection::btree_map(
            "[a-d]",
            (prop::option::of("[a-c]{1,2}"), prop::option::of(0u16..4)),
            0..4,
        ),
        prop::collection::btree_set("[a-c]", 0..3),
        prop::collection::vec("[a-c]", 0..4),
    )
        .prop_map(|(interfaces, tags, regles)| {
            let mut vues = BTreeSet::new();
            let regles = regles
                .into_iter()
                .filter(|r| vues.insert(r.clone()))
                .collect();
            Contenu {
                interfaces,
                tags,
                regles,
            }
        })
}

/// Une modification d'un contenu.
#[derive(Debug, Clone)]
struct Mutation {
    genre: u8,
    nom: String,
    valeur: String,
}

fn mutation() -> impl Strategy<Value = Mutation> {
    (0u8..6, "[a-d]", "[a-c]{1,2}").prop_map(|(genre, nom, valeur)| Mutation { genre, nom, valeur })
}

fn muter(c: &Contenu, m: &Mutation) -> Contenu {
    let mut r = c.clone();
    match m.genre {
        0 => r.interfaces.entry(m.nom.clone()).or_default().0 = Some(m.valeur.clone()),
        1 => r.interfaces.entry(m.nom.clone()).or_default().1 = Some(m.valeur.len() as u16 + 10),
        2 => {
            r.interfaces.remove(&m.nom);
        }
        3 => {
            r.tags.insert(m.valeur.clone());
        }
        4 => {
            r.tags.remove(&m.valeur);
        }
        _ => r.regles.reverse(),
    }
    r
}

fn melange(graine: u64, texte: &str) -> u64 {
    let mut h = graine ^ 0x9e37_79b9_7f4a_7c15;
    for b in texte.bytes() {
        h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        h ^= h >> 29;
    }
    h
}

/// Construit l'arbre d'un contenu ; `graine` change l'ordre d'insertion (interfaces, feuilles,
/// étiquettes, place des règles), jamais le contenu.
fn construire(c: &Contenu, graine: u64) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    let regles = |a: &mut ArbreDonnees| {
        for r in &c.regles {
            reussi(
                a.creer(&ch(&format!("/ex-st:conf/regle[id='{r}']"))),
                "règle",
            );
        }
    };
    if graine & 2 == 0 {
        regles(&mut a);
    }
    let mut noms: Vec<&String> = c.interfaces.keys().collect();
    noms.sort_by_key(|nom| melange(graine, nom));
    for nom in noms {
        let (description, mtu) = &c.interfaces[nom];
        let base = format!("/ex-st:conf/interface[name='{nom}']");
        reussi(a.creer(&ch(&base)), "interface");
        let mut feuilles: Vec<(String, String)> = Vec::new();
        if let Some(d) = description {
            feuilles.push((format!("{base}/description"), d.clone()));
        }
        if let Some(m) = mtu {
            feuilles.push((format!("{base}/mtu"), m.to_string()));
        }
        if graine & 1 == 1 {
            feuilles.reverse();
        }
        for (chemin, valeur) in feuilles {
            reussi(a.definir_texte(&ch(&chemin), &valeur), &chemin);
        }
    }
    let mut tags: Vec<&String> = c.tags.iter().collect();
    tags.sort_by_key(|t| melange(graine, t));
    for t in tags {
        reussi(
            a.definir_texte(&ch(&format!("/ex-st:conf/tag[.='{t}']")), t),
            "tag",
        );
    }
    if graine & 2 == 2 {
        regles(&mut a);
    }
    a
}

/// Chemins de tous les nœuds de l'arbre (la racine en plus).
fn chemins(a: &ArbreDonnees) -> Vec<CheminDonnees> {
    let mut v = vec![CheminDonnees::racine()];
    v.extend(a.parcourir().map(|(c, _)| c));
    v
}

/// Deuxième contenu d'une paire : indépendant, identique, ou légèrement modifié.
fn paire() -> impl Strategy<Value = (Contenu, Contenu)> {
    (contenu(), contenu(), 0u8..3, mutation()).prop_map(|(a, autre, mode, m)| {
        let b = match mode {
            0 => autre,
            1 => a.clone(),
            _ => muter(&a, &m),
        };
        (a, b)
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_meme_contenu_meme_empreinte(c in contenu(), g1 in any::<u64>(), g2 in any::<u64>()) {
        let a = construire(&c, g1);
        let b = construire(&c, g2);
        prop_assert_eq!(chemins(&a), chemins(&b));
        for chemin in chemins(&a) {
            let ea = empreinte_arbre(&a, &chemin);
            prop_assert!(ea.is_some(), "pas d'empreinte à {}", chemin);
            prop_assert_eq!(ea, empreinte_arbre(&b, &chemin), "à {}", chemin);
        }
        prop_assert_eq!(racine(&a), racine(&b));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_contenu_different_empreinte_differente(
        (ca, cb) in paire(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = construire(&ca, g1);
        let b = construire(&cb, g2);
        let d = reussi(diff(&a, &b), "différence");
        // Égales si et seulement si la différence est vide.
        prop_assert_eq!(racine(&a) == racine(&b), d.est_vide());
        prop_assert!(racine(&a).is_some() && racine(&b).is_some());
        // Et un contenu égal donne les mêmes empreintes partout.
        if d.est_vide() {
            for chemin in chemins(&a) {
                prop_assert_eq!(empreinte_arbre(&a, &chemin), empreinte_arbre(&b, &chemin));
            }
        }
        prop_assert_eq!(ca == cb, d.est_vide());
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_branches_differentes_egal_diff(
        (ca, cb) in paire(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = construire(&ca, g1);
        let b = construire(&cb, g2);
        let attendu = reussi(diff(&a, &b), "différence").chemins_touches();
        let lu = reussi(
            branches_differentes(&a, &b, &CheminDonnees::racine()),
            "branches_differentes",
        );
        prop_assert!(lu.windows(2).all(|w| w[0] < w[1]), "pas trié : {:?}", lu);
        prop_assert_eq!(lu, attendu);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_racine_change_ssi_diff_non_vide(
        c in contenu(),
        m in mutation(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
    ) {
        let a = construire(&c, g1);
        let modifie = muter(&c, &m);
        let b = construire(&modifie, g2);
        let d = reussi(diff(&a, &b), "différence");
        prop_assert_eq!(racine(&a) != racine(&b), !d.est_vide());
        // Une modification qui ne change pas le contenu laisse la racine telle quelle.
        prop_assert_eq!(c == modifie, racine(&a) == racine(&b));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_changement_local_ne_change_pas_les_freres(
        mut c in contenu(),
        g1 in any::<u64>(),
        g2 in any::<u64>(),
        nouvelle in "[x-z]{1,2}",
    ) {
        // Une interface « k » avec une description ; on change cette description.
        c.interfaces.insert("k".to_owned(), (Some("d".to_owned()), Some(7)));
        let mut c2 = c.clone();
        c2.interfaces.insert("k".to_owned(), (Some(nouvelle), Some(7)));
        let a = construire(&c, g1);
        let b = construire(&c2, g2);
        let modifie = ch("/ex-st:conf/interface[name='k']/description");
        for chemin in chemins(&a) {
            let ea = empreinte_arbre(&a, &chemin);
            let eb = empreinte_arbre(&b, &chemin);
            prop_assert!(ea.is_some() && eb.is_some(), "absente à {}", chemin);
            if chemin.est_prefixe_de(&modifie) {
                // Le nœud modifié, ses ancêtres et la racine changent.
                prop_assert_ne!(ea, eb, "{} aurait dû changer", chemin);
            } else if modifie.est_prefixe_de(&chemin) {
                // Descendants du nœud modifié : une feuille n'en a pas.
                prop_assert!(false, "descendant inattendu {}", chemin);
            } else {
                // Toute autre branche : inchangée.
                prop_assert_eq!(ea, eb, "{} n'aurait pas dû changer", chemin);
            }
        }
    }
}
