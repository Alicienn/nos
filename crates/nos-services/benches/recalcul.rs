//! Banc Criterion des opérations d'index du recalcul sur une flotte synthétique.

use criterion::{Criterion, criterion_group, criterion_main};
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_services::memoire::IdInstance;
use nos_services::recalcul::MoteurRecalcul;
use std::hint::black_box;

const FLOTTE: usize = 500;
const LIGNES_PAR_EQUIPEMENT: usize = 200;

fn fixtures() -> (Vec<IdInstance>, Vec<Vec<String>>) {
    let instances = (0..FLOTTE)
        .map(|n| {
            let chemin = CheminDonnees::depuis_etapes(vec![Etape::nouvelle(
                Some("bench"),
                "vpn",
                Predicat::Cles(vec![("name".to_owned(), format!("vpn-{n:03}"))]),
            )]);
            IdInstance::depuis_chemin(&chemin)
        })
        .collect();
    let configurations = (0..FLOTTE)
        .map(|equipement| {
            (0..LIGNES_PAR_EQUIPEMENT)
                .map(|ligne| {
                    format!(
                        "interface-{equipement:03}/parametre-{ligne:03}=valeur-{equipement}-{ligne}"
                    )
                })
                .collect()
        })
        .collect();
    (instances, configurations)
}

fn precharger(instances: &[IdInstance]) -> MoteurRecalcul {
    let mut moteur = MoteurRecalcul::nouveau();
    for instance in instances {
        moteur.indexer(instance, &["/bench:global/parametre".to_owned()]);
    }
    moteur
}

fn benchmarks(c: &mut Criterion) {
    let (instances, configurations) = fixtures();
    let mut groupe = c.benchmark_group("recalcul");
    groupe.bench_function("creation_500", |b| {
        b.iter(|| {
            let moteur = precharger(black_box(&instances));
            black_box(
                configurations
                    .iter()
                    .flat_map(|configuration| configuration.iter())
                    .map(|ligne| black_box(ligne.len()))
                    .sum::<usize>(),
            );
            black_box(moteur)
        });
    });
    let moteur_initial = precharger(&instances);
    groupe.bench_function("modification_5_sur_500", |b| {
        b.iter(|| {
            let mut moteur = moteur_initial.clone();
            for instance in instances.iter().take(5) {
                moteur.indexer(instance, &["/bench:global/nouveau-parametre".to_owned()]);
            }
            black_box(
                configurations
                    .iter()
                    .take(5)
                    .flat_map(|configuration| configuration.iter())
                    .map(|ligne| black_box(ligne.len()))
                    .sum::<usize>(),
            );
            black_box(moteur)
        });
    });
    groupe.finish();
}

criterion_group!(recalcul, benchmarks);
criterion_main!(recalcul);
