//! Criterion "diff" measurement benchmark (WP114).
//!
//! Required measurements:
//! - `identical_items_50k`: two equal trees of 50 000 leaves.
//! - `modified_1pc_50k`: 1 % of the leaves modified (500 out of 50 000).
//! - `apply_50k`: application of the 1 % difference on 50 000 leaves.
//! - `order_user_10k`: user-ordered list of 10 000 entries, 10 moves.

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use nos_data::tree::{DataTree, Position};
use nos_data::path::DataPath;
use nos_data::diff::{apply, diff};
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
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

fn ok_or_panic<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e}"),
    }
}

fn bench_ctx() -> Arc<YangContext> {
    let builder = ok_or_panic(
        ContextBuilder::new().add_module_text(YANG_BENCH, FormatSource::Yang),
        "chargement du modèle YANG de banc",
    );
    let ctx = ok_or_panic(
        builder.compile(),
        "compilation du contexte YANG pour le banc",
    );
    Arc::new(ctx)
}

/// Prepares two trees of 50 000 leaves (25 000 items x 2 leaves: id + val).
/// If `modify_1pc` is true, 500 items have their `val` leaf modified (1 % of the 50 000 leaves).
fn prepare_trees_50k(modify_1pc: bool) -> (DataTree, DataTree) {
    let ctx = bench_ctx();
    let mut a = DataTree::new(ctx);

    // 25 000 items * 2 leaves (id, val) = 50 000 leaves
    for i in 0..25_000u32 {
        let child_id = ok_or_panic(
            DataPath::parse(&format!("/b-diff:racine/item[id='{i}']/val")),
            "chemin valide",
        );
        ok_or_panic(
            a.define_leaf(&child_id, DataValue::Uint32(i)),
            "définition de feuille dans l'arbre",
        );
    }

    let mut b = a.clone();
    if modify_1pc {
        // Modify 1 % of the 50 000 leaves = 500 leaves
        for i in 0..500u32 {
            let child_value = ok_or_panic(
                DataPath::parse(&format!("/b-diff:racine/item[id='{i}']/val")),
                "chemin valide",
            );
            ok_or_panic(
                b.define_leaf(&child_value, DataValue::Uint32(i + 1_000_000)),
                "modification de feuille",
            );
        }
    }

    (a, b)
}

/// Prepares two trees with a user list of 10 000 entries, of which 10 are moved.
fn prepare_user_trees_10k() -> (DataTree, DataTree) {
    let ctx = bench_ctx();
    let mut a = DataTree::new(ctx);

    for i in 0..10_000u32 {
        let cur_path = ok_or_panic(
            DataPath::parse(&format!("/b-diff:racine/regle[seq='{i}']")),
            "chemin de règle valide",
        );
        ok_or_panic(
            a.place(&cur_path, Position::Last),
            "placement en dernier dans la liste",
        );
    }

    let mut b = a.clone();
    // 10 moves to the head
    for i in 0..10u32 {
        let seq = 5000 + i * 100;
        let cur_path = ok_or_panic(
            DataPath::parse(&format!("/b-diff:racine/regle[seq='{seq}']")),
            "chemin de déplacement valide",
        );
        ok_or_panic(b.place(&cur_path, Position::First), "déplacement en premier");
    }

    (a, b)
}

fn identical_items_50k(c: &mut Criterion) {
    let (a, b) = prepare_trees_50k(false);
    // Verification outside the measured loop.
    let d = ok_or_panic(diff(&a, &b), "diff de configs identiques");
    assert!(
        d.is_empty(),
        "deux arbres égaux doivent donner une différence vide"
    );
    c.bench_function("identiques_50k", |bencher| {
        bencher.iter(|| {
            let d = ok_or_panic(
                diff(black_box(&a), black_box(&b)),
                "diff de configs identiques",
            );
            black_box(d);
        });
    });
}

fn modified_1pc_50k(c: &mut Criterion) {
    let (a, b) = prepare_trees_50k(true);
    // Verification outside the measured loop: 500 modified leaves, nothing else.
    let d = ok_or_panic(diff(&a, &b), "diff de configs modifiées de 1%");
    assert_eq!(d.summary().modifies, 500);
    assert_eq!(d.changes().len(), 500);
    c.bench_function("modifie_1pc_50k", |bencher| {
        bencher.iter(|| {
            let d = ok_or_panic(
                diff(black_box(&a), black_box(&b)),
                "diff de configs modifiées de 1%",
            );
            black_box(d);
        });
    });
}

fn apply_50k(c: &mut Criterion) {
    let (a, b) = prepare_trees_50k(true);
    let d = ok_or_panic(diff(&a, &b), "calcul du diff de 1%");
    // Verification outside the measured loop: applying the difference to A yields B (I7).
    let mut verified = a.clone();
    ok_or_panic(apply(&mut verified, &d), "appliquer doit rendre Ok");
    assert_eq!(verified, b, "l'application du diff doit donner b");
    c.bench_function("appliquer_50k", |bencher| {
        bencher.iter_batched(
            || a.clone(),
            |mut tree| {
                ok_or_panic(
                    apply(&mut tree, black_box(&d)),
                    "appliquer doit rendre Ok",
                );
                black_box(tree);
            },
            BatchSize::SmallInput,
        );
    });
}

fn order_user_10k(c: &mut Criterion) {
    let (a, b) = prepare_user_trees_10k();
    // Verification outside the measured loop: 10 moved entries (I10), and I7.
    let d = ok_or_panic(diff(&a, &b), "diff sur liste utilisateur");
    assert_eq!(d.summary().moved, 10);
    assert_eq!(d.changes().len(), 10);
    let mut verified = a.clone();
    ok_or_panic(
        apply(&mut verified, &d),
        "appliquer sur liste utilisateur",
    );
    assert_eq!(verified, b);
    c.bench_function("ordre_utilisateur_10k", |bencher| {
        bencher.iter(|| {
            let d = ok_or_panic(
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
    targets = identical_items_50k, modified_1pc_50k, apply_50k, order_user_10k
}
criterion_main!(benches);
