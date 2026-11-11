//! Banc de mesure Criterion « diff » (WP114).
//!
//! Mesures requises :
//! - `identiques_50k` : deux arbres égaux de 50 000 feuilles.
//! - `modifie_1pc_50k` : 1 % des feuilles modifiées (500 sur 50 000).
//! - `appliquer_50k` : application de la différence de 1 % sur 50 000 feuilles.
//! - `ordre_utilisateur_10k` : liste ordonnée par l'utilisateur de 10 000 entrées, 10 déplacements.

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use nos_data::arbre::{ArbreDonnees, Position};
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{appliquer, diff};
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use std::hint::black_box;
use std::sync::Arc;

const YANG_BENCH: &str = r#"
module b-diff {
  yang-version 1.1; namespace "urn:bench:diff"; prefix bd;
  container racine {
    list item {
      key id;
      leaf id { type uint32; }
      leaf val { type uint32; }
    }
    list regle {
      key seq;
      ordered-by user;
      leaf seq { type uint32; }
      leaf action { type string; }
    }
  }
}
"#;

fn ok_ou_panique<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e}"),
    }
}

fn bench_ctx() -> Arc<ContexteYang> {
    let builder = ok_ou_panique(
        ConstructeurContexte::nouveau().ajouter_module_texte(YANG_BENCH, FormatSource::Yang),
        "chargement du modèle YANG de banc",
    );
    let ctx = ok_ou_panique(
        builder.compiler(),
        "compilation du contexte YANG pour le banc",
    );
    Arc::new(ctx)
}

/// Prépare deux arbres de 50 000 feuilles (25 000 items x 2 feuilles : id + val).
/// Si `modifier_1pc` est vrai, 500 items ont leur feuille `val` modifiée (1 % des 50 000 feuilles).
fn preparer_arbres_50k(modifier_1pc: bool) -> (ArbreDonnees, ArbreDonnees) {
    let ctx = bench_ctx();
    let mut a = ArbreDonnees::nouveau(ctx);

    // 25 000 items * 2 feuilles (id, val) = 50 000 feuilles
    for i in 0..25_000u32 {
        let ch_id = ok_ou_panique(
            CheminDonnees::analyser(&format!("/b-diff:racine/item[id='{i}']/val")),
            "chemin valide",
        );
        ok_ou_panique(
            a.definir_feuille(&ch_id, Valeur::Uint32(i)),
            "définition de feuille dans l'arbre",
        );
    }

    let mut b = a.clone();
    if modifier_1pc {
        // Modifier 1 % des 50 000 feuilles = 500 feuilles
        for i in 0..500u32 {
            let ch_val = ok_ou_panique(
                CheminDonnees::analyser(&format!("/b-diff:racine/item[id='{i}']/val")),
                "chemin valide",
            );
            ok_ou_panique(
                b.definir_feuille(&ch_val, Valeur::Uint32(i + 1_000_000)),
                "modification de feuille",
            );
        }
    }

    (a, b)
}

/// Prépare deux arbres avec une liste utilisateur de 10 000 entrées, dont 10 déplacées.
fn preparer_arbres_user_10k() -> (ArbreDonnees, ArbreDonnees) {
    let ctx = bench_ctx();
    let mut a = ArbreDonnees::nouveau(ctx);

    for i in 0..10_000u32 {
        let ch = ok_ou_panique(
            CheminDonnees::analyser(&format!("/b-diff:racine/regle[seq='{i}']")),
            "chemin de règle valide",
        );
        ok_ou_panique(
            a.placer(&ch, Position::Dernier),
            "placement en dernier dans la liste",
        );
    }

    let mut b = a.clone();
    // 10 déplacements vers la tête
    for i in 0..10u32 {
        let seq = 5000 + i * 100;
        let ch = ok_ou_panique(
            CheminDonnees::analyser(&format!("/b-diff:racine/regle[seq='{seq}']")),
            "chemin de déplacement valide",
        );
        ok_ou_panique(b.placer(&ch, Position::Premier), "déplacement en premier");
    }

    (a, b)
}

fn identiques_50k(c: &mut Criterion) {
    let (a, b) = preparer_arbres_50k(false);
    // Vérification hors de la boucle mesurée.
    let d = ok_ou_panique(diff(&a, &b), "diff de configs identiques");
    assert!(
        d.est_vide(),
        "deux arbres égaux doivent donner une différence vide"
    );
    c.bench_function("identiques_50k", |bencher| {
        bencher.iter(|| {
            let d = ok_ou_panique(
                diff(black_box(&a), black_box(&b)),
                "diff de configs identiques",
            );
            black_box(d);
        });
    });
}

fn modifie_1pc_50k(c: &mut Criterion) {
    let (a, b) = preparer_arbres_50k(true);
    // Vérification hors de la boucle mesurée : 500 feuilles modifiées, rien d'autre.
    let d = ok_ou_panique(diff(&a, &b), "diff de configs modifiées de 1%");
    assert_eq!(d.resume().modifies, 500);
    assert_eq!(d.changements().len(), 500);
    c.bench_function("modifie_1pc_50k", |bencher| {
        bencher.iter(|| {
            let d = ok_ou_panique(
                diff(black_box(&a), black_box(&b)),
                "diff de configs modifiées de 1%",
            );
            black_box(d);
        });
    });
}

fn appliquer_50k(c: &mut Criterion) {
    let (a, b) = preparer_arbres_50k(true);
    let d = ok_ou_panique(diff(&a, &b), "calcul du diff de 1%");
    // Vérification hors de la boucle mesurée : appliquer la différence à A donne B (I7).
    let mut verifie = a.clone();
    ok_ou_panique(appliquer(&mut verifie, &d), "appliquer doit rendre Ok");
    assert_eq!(verifie, b, "l'application du diff doit donner b");
    c.bench_function("appliquer_50k", |bencher| {
        bencher.iter_batched(
            || a.clone(),
            |mut arbre| {
                ok_ou_panique(
                    appliquer(&mut arbre, black_box(&d)),
                    "appliquer doit rendre Ok",
                );
                black_box(arbre);
            },
            BatchSize::SmallInput,
        );
    });
}

fn ordre_utilisateur_10k(c: &mut Criterion) {
    let (a, b) = preparer_arbres_user_10k();
    // Vérification hors de la boucle mesurée : 10 entrées déplacées (I10), et I7.
    let d = ok_ou_panique(diff(&a, &b), "diff sur liste utilisateur");
    assert_eq!(d.resume().deplaces, 10);
    assert_eq!(d.changements().len(), 10);
    let mut verifie = a.clone();
    ok_ou_panique(
        appliquer(&mut verifie, &d),
        "appliquer sur liste utilisateur",
    );
    assert_eq!(verifie, b);
    c.bench_function("ordre_utilisateur_10k", |bencher| {
        bencher.iter(|| {
            let d = ok_ou_panique(
                diff(black_box(&a), black_box(&b)),
                "diff sur liste utilisateur",
            );
            black_box(d);
        });
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = identiques_50k, modifie_1pc_50k, appliquer_50k, ordre_utilisateur_10k
}
criterion_main!(benches);
