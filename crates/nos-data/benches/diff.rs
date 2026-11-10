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
use nos_data::erreurs::ErreurDonnees;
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

fn bench_ctx() -> Arc<ContexteYang> {
    let builder = ConstructeurContexte::nouveau();
    if let Ok(b) = builder.ajouter_module_texte(YANG_BENCH, FormatSource::Yang)
        && let Ok(ctx) = b.compiler()
    {
        return Arc::new(ctx);
    }
    match ConstructeurContexte::nouveau().compiler() {
        Ok(c) => Arc::new(c),
        Err(_) => std::process::abort(),
    }
}

/// Prépare deux arbres de 50 000 feuilles (25 000 items x 2 feuilles : id + val).
/// Si `modifier_1pc` est vrai, 250 items ont leur feuille `val` modifiée (1 % des 25 000 feuilles val).
fn preparer_arbres_50k(modifier_1pc: bool) -> Result<(ArbreDonnees, ArbreDonnees), ErreurDonnees> {
    let ctx = bench_ctx();
    let mut a = ArbreDonnees::nouveau(ctx);

    // 25 000 items * 2 feuilles (id, val) = 50 000 feuilles
    for i in 0..25_000u32 {
        if let Ok(ch_id) = CheminDonnees::analyser(&format!("/b-diff:racine/item[id='{i}']/val")) {
            a.definir_feuille(&ch_id, Valeur::Uint32(i))?;
        }
    }

    let mut b = a.clone();
    if modifier_1pc {
        // Modifier 1 % des feuilles val (250 feuilles)
        for i in 0..250u32 {
            if let Ok(ch_val) =
                CheminDonnees::analyser(&format!("/b-diff:racine/item[id='{i}']/val"))
            {
                b.definir_feuille(&ch_val, Valeur::Uint32(i + 1_000_000))?;
            }
        }
    }

    Ok((a, b))
}

/// Prépare deux arbres avec une liste utilisateur de 10 000 entrées, dont 10 déplacées.
fn preparer_arbres_user_10k() -> Result<(ArbreDonnees, ArbreDonnees), ErreurDonnees> {
    let ctx = bench_ctx();
    let mut a = ArbreDonnees::nouveau(ctx);

    for i in 0..10_000u32 {
        if let Ok(ch) = CheminDonnees::analyser(&format!("/b-diff:racine/regle[seq='{i}']")) {
            a.placer(&ch, Position::Dernier)?;
        }
    }

    let mut b = a.clone();
    // 10 déplacements vers la tête
    for i in 0..10u32 {
        let seq = 5000 + i * 100;
        if let Ok(ch) = CheminDonnees::analyser(&format!("/b-diff:racine/regle[seq='{seq}']")) {
            b.placer(&ch, Position::Premier)?;
        }
    }

    Ok((a, b))
}

fn identiques_50k(c: &mut Criterion) {
    let (a, b) = match preparer_arbres_50k(false) {
        Ok(p) => p,
        Err(_) => return,
    };
    c.bench_function("identiques_50k", |bencher| {
        bencher.iter(|| {
            if let Ok(d) = diff(black_box(&a), black_box(&b)) {
                black_box(d);
            }
        });
    });
}

fn modifie_1pc_50k(c: &mut Criterion) {
    let (a, b) = match preparer_arbres_50k(true) {
        Ok(p) => p,
        Err(_) => return,
    };
    c.bench_function("modifie_1pc_50k", |bencher| {
        bencher.iter(|| {
            if let Ok(d) = diff(black_box(&a), black_box(&b)) {
                black_box(d);
            }
        });
    });
}

fn appliquer_50k(c: &mut Criterion) {
    let (a, b) = match preparer_arbres_50k(true) {
        Ok(p) => p,
        Err(_) => return,
    };
    let d = match diff(&a, &b) {
        Ok(diff) => diff,
        Err(_) => return,
    };
    c.bench_function("appliquer_50k", |bencher| {
        bencher.iter_batched(
            || a.clone(),
            |mut arbre| {
                let _ = appliquer(&mut arbre, black_box(&d));
            },
            BatchSize::SmallInput,
        );
    });
}

fn ordre_utilisateur_10k(c: &mut Criterion) {
    let (a, b) = match preparer_arbres_user_10k() {
        Ok(p) => p,
        Err(_) => return,
    };
    c.bench_function("ordre_utilisateur_10k", |bencher| {
        bencher.iter(|| {
            if let Ok(d) = diff(black_box(&a), black_box(&b)) {
                black_box(d);
            }
        });
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = identiques_50k, modifie_1pc_50k, appliquer_50k, ordre_utilisateur_10k
}
criterion_main!(benches);
