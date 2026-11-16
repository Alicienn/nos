//! Banc criterion des calculs de plan sur des configurations de grande taille.

use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use nos_connect::profile::EffectiveSettings;
use nos_data::tree::{DataTree, IdDatastore};
use nos_data::path::DataPath;
use nos_data::codec_xml::{EncodingOptions, encoder_edition_xml};
use nos_data::defaults::{DefaultMode, reduced_form};
use nos_data::diff::diff;
use nos_data::merge::{DefaultOperation, Deletion};
use nos_data::validation::{OptionsValidation, Scope, validate};
use nos_store::engine::{ConfigStored, DeviceId, CommitNumber};
use nos_txn::plan::compute_plan;
use nos_yang::context::{ContextBuilder, FormatSource};

const YANG: &str = r#"
module bench-plan {
  yang-version 1.1; namespace "urn:nos:bench:plan"; prefix bp;
  list interface {
    key nom;
    leaf nom { type string; }
    leaf description { type string; }
  }
}
"#;

fn context() -> Option<Arc<nos_yang::context::YangContext>> {
    let outcome = ContextBuilder::new()
        .add_module_text(YANG, FormatSource::Yang)
        .and_then(|c| c.compile());
    outcome.ok().map(Arc::new)
}

fn config(ctx: &Arc<nos_yang::context::YangContext>, count: usize) -> Option<DataTree> {
    let mut tree = DataTree::new(Arc::clone(ctx));
    for n in 0..count {
        let path = DataPath::parse(&format!(
            "/bench-plan:interface[nom='if{n:05}']/description"
        ));
        path
            .ok()
            .and_then(|p| tree.define_text(&p, "description stable").ok())?;
    }
    Some(tree)
}

fn prepare(
    count: usize,
    creations: usize,
) -> Option<(DeviceId, ConfigStored, DataTree, EffectiveSettings)> {
    let ctx = context()?;
    let base = config(&ctx, count)?;
    let mut desired = base.clone();
    if creations == 0 {
        let path = DataPath::parse(&format!(
            "/bench-plan:interface[nom='if{:05}']/description",
            count / 2
        ));
        path
            .ok()
            .and_then(|p| desired.define_text(&p, "description modifiee").ok())?;
    } else {
        for n in count..count + creations {
            let path = DataPath::parse(&format!(
                "/bench-plan:interface[nom='if{n:05}']/description"
            ));
            path
                .ok()
                .and_then(|p| desired.define_text(&p, "nouvelle interface").ok())?;
        }
    }
    let stored = ConfigStored {
        tree: base.clone(),
        version: CommitNumber(1),
        fingerprint_schema: ctx.fingerprint(),
    };
    let settings = EffectiveSettings {
        target: IdDatastore::Running,
        acquire_lock: false,
        validate: false,
        deletion: Deletion::Delete,
        default_operation: DefaultOperation::Merge,
        defaults_mode: DefaultMode::Reduce,
        read_filters: Vec::new(),
    };
    let id = DeviceId::new("bench").ok()?;
    Some((id, stored, desired, settings))
}

fn bench_plan(c: &mut Criterion) {
    let case = [
        ("plan_petite_transaction", prepare(3, 0)),
        ("plan_une_description_50k", prepare(25_000, 0)),
        ("plan_cent_interfaces_50k", prepare(24_950, 100)),
    ];
    for (name, data) in case {
        let Some((id, base, desired, settings)) = data else {
            eprintln!("{name} ignoré : fixture YANG invalide");
            continue;
        };
        c.bench_function(name, |b| {
            b.iter(|| {
                let outcome = compute_plan(&id, &base, std::hint::black_box(&desired), &settings);
                std::hint::black_box(outcome)
            });
        });
    }

    if let Some((_, base, desired, _)) = prepare(25_000, 0) {
        let mut group = c.benchmark_group("plan_50k_etapes");
        group.sample_size(10);
        group.bench_function("validation_cible", |b| {
            b.iter(|| {
                std::hint::black_box(validate(
                    std::hint::black_box(&desired),
                    &OptionsValidation {
                        scope: Scope::Config,
                    },
                ))
            });
        });
        group.bench_function("normalisation_deux_arbres", |b| {
            b.iter(|| {
                std::hint::black_box((
                    reduced_form(std::hint::black_box(&base.tree)),
                    reduced_form(std::hint::black_box(&desired)),
                ))
            });
        });
        let a = reduced_form(&base.tree);
        let b_target = reduced_form(&desired);
        group.bench_function("diff", |b| {
            b.iter(|| {
                std::hint::black_box(diff(
                    std::hint::black_box(&a),
                    std::hint::black_box(&b_target),
                ))
            });
        });
        if let Ok(difference) = diff(&a, &b_target) {
            let edition = difference.in_revision(Deletion::Delete);
            group.bench_function("encodage_xml", |b| {
                b.iter(|| {
                    std::hint::black_box(encoder_edition_xml(
                        std::hint::black_box(&edition),
                        &EncodingOptions::default(),
                    ))
                });
            });
        }
        group.finish();
    }
}

criterion_group!(benches, bench_plan);
criterion_main!(benches);
