//! Banc criterion des calculs de plan sur des configurations de grande taille.

use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsEncodage, encoder_edition_xml};
use nos_data::defauts::{ModeDefauts, forme_reduite};
use nos_data::diff::diff;
use nos_data::fusion::{OperationParDefaut, Suppression};
use nos_data::validation::{OptionsValidation, Portee, valider};
use nos_store::moteur::{ConfigStockee, IdEquipement, NumeroCommit};
use nos_txn::plan::calculer_plan;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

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

fn contexte() -> Option<Arc<nos_yang::contexte::ContexteYang>> {
    let resultat = ConstructeurContexte::nouveau()
        .ajouter_module_texte(YANG, FormatSource::Yang)
        .and_then(|c| c.compiler());
    resultat.ok().map(Arc::new)
}

fn config(ctx: &Arc<nos_yang::contexte::ContexteYang>, count: usize) -> Option<ArbreDonnees> {
    let mut arbre = ArbreDonnees::nouveau(Arc::clone(ctx));
    for n in 0..count {
        let chemin = CheminDonnees::analyser(&format!(
            "/bench-plan:interface[nom='if{n:05}']/description"
        ));
        chemin
            .ok()
            .and_then(|p| arbre.definir_texte(&p, "description stable").ok())?;
    }
    Some(arbre)
}

fn preparer(
    count: usize,
    creations: usize,
) -> Option<(IdEquipement, ConfigStockee, ArbreDonnees, ReglagesEffectifs)> {
    let ctx = contexte()?;
    let base = config(&ctx, count)?;
    let mut voulue = base.clone();
    if creations == 0 {
        let chemin = CheminDonnees::analyser(&format!(
            "/bench-plan:interface[nom='if{:05}']/description",
            count / 2
        ));
        chemin
            .ok()
            .and_then(|p| voulue.definir_texte(&p, "description modifiee").ok())?;
    } else {
        for n in count..count + creations {
            let chemin = CheminDonnees::analyser(&format!(
                "/bench-plan:interface[nom='if{n:05}']/description"
            ));
            chemin
                .ok()
                .and_then(|p| voulue.definir_texte(&p, "nouvelle interface").ok())?;
        }
    }
    let stockee = ConfigStockee {
        arbre: base.clone(),
        version: NumeroCommit(1),
        empreinte_schema: ctx.empreinte(),
    };
    let reglages = ReglagesEffectifs {
        cible: IdDatastore::Running,
        verrouiller: false,
        valider: false,
        suppression: Suppression::Delete,
        operation_par_defaut: OperationParDefaut::Fusion,
        mode_defauts: ModeDefauts::Reduire,
        filtres_lecture: Vec::new(),
    };
    let id = IdEquipement::nouveau("bench").ok()?;
    Some((id, stockee, voulue, reglages))
}

fn bench_plan(c: &mut Criterion) {
    let cas = [
        ("plan_petite_transaction", preparer(3, 0)),
        ("plan_une_description_50k", preparer(25_000, 0)),
        ("plan_cent_interfaces_50k", preparer(24_950, 100)),
    ];
    for (nom, donnees) in cas {
        let Some((id, base, voulue, reglages)) = donnees else {
            eprintln!("{nom} ignoré : fixture YANG invalide");
            continue;
        };
        c.bench_function(nom, |b| {
            b.iter(|| {
                let resultat = calculer_plan(&id, &base, std::hint::black_box(&voulue), &reglages);
                std::hint::black_box(resultat)
            });
        });
    }

    if let Some((_, base, voulue, _)) = preparer(25_000, 0) {
        let mut groupe = c.benchmark_group("plan_50k_etapes");
        groupe.sample_size(10);
        groupe.bench_function("validation_cible", |b| {
            b.iter(|| {
                std::hint::black_box(valider(
                    std::hint::black_box(&voulue),
                    &OptionsValidation {
                        portee: Portee::Config,
                    },
                ))
            });
        });
        groupe.bench_function("normalisation_deux_arbres", |b| {
            b.iter(|| {
                std::hint::black_box((
                    forme_reduite(std::hint::black_box(&base.arbre)),
                    forme_reduite(std::hint::black_box(&voulue)),
                ))
            });
        });
        let a = forme_reduite(&base.arbre);
        let b_cible = forme_reduite(&voulue);
        groupe.bench_function("diff", |b| {
            b.iter(|| {
                std::hint::black_box(diff(
                    std::hint::black_box(&a),
                    std::hint::black_box(&b_cible),
                ))
            });
        });
        if let Ok(difference) = diff(&a, &b_cible) {
            let edition = difference.en_edition(Suppression::Delete);
            groupe.bench_function("encodage_xml", |b| {
                b.iter(|| {
                    std::hint::black_box(encoder_edition_xml(
                        std::hint::black_box(&edition),
                        &OptionsEncodage::default(),
                    ))
                });
            });
        }
        groupe.finish();
    }
}

criterion_group!(benches, bench_plan);
criterion_main!(benches);
