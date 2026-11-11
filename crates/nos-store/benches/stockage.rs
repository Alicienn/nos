//! Banc local de primitives de stockage pour le jalon J2.
//!
//! Les charges et identifiants sont déterministes. En mode sans feature, seul redb est mesuré ;
//! avec `--features rocksdb`, les deux moteurs reçoivent les mêmes clés et valeurs.

use std::error::Error;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use criterion::{Criterion, criterion_group, criterion_main};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::hint::black_box;

const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("charge");
const PETITES_VERSIONS: usize = 1_000;
const GROS_EQUIPEMENTS: usize = 100;
const LIGNES_PAR_CONFIG: usize = 50_000;
static DOSSIER_ID: AtomicU64 = AtomicU64::new(0);

type Resultat<T> = Result<T, Box<dyn Error>>;

fn nouveau_dossier(nom: &str) -> Resultat<PathBuf> {
    let id = DOSSIER_ID.fetch_add(1, Ordering::Relaxed);
    let chemin =
        std::env::temp_dir().join(format!("nos-store-banc-{}-{nom}-{id}", std::process::id()));
    fs::create_dir_all(&chemin)?;
    Ok(chemin)
}

fn effacer_dossier(chemin: &PathBuf) -> Resultat<()> {
    fs::remove_dir_all(chemin)?;
    Ok(())
}

fn valeur_fixe(index: usize, taille: usize) -> Vec<u8> {
    let mut valeur = vec![0; taille];
    let graine = (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for (position, octet) in valeur.iter_mut().enumerate() {
        *octet = (graine.rotate_left((position % 64) as u32) as u8).wrapping_add(position as u8);
    }
    valeur
}

fn cle(index: usize) -> String {
    format!("equipement/{index:05}/version/{:010}", index % 10_000)
}

fn redb_ecriture(nom: &str, entrees: &[(String, Vec<u8>)]) -> Resultat<u64> {
    let dossier = nouveau_dossier(nom)?;
    let base = Database::create(dossier.join("store.redb"))?;
    for (cle, valeur) in entrees {
        let transaction = base.begin_write()?;
        {
            let mut table = transaction.open_table(TABLE)?;
            table.insert(cle.as_str(), valeur.as_slice())?;
        }
        transaction.commit()?;
    }
    let taille = fs::metadata(dossier.join("store.redb"))?.len();
    drop(base);
    effacer_dossier(&dossier)?;
    Ok(taille)
}

fn redb_lecture(nom: &str, entrees: &[(String, Vec<u8>)]) -> Resultat<usize> {
    let dossier = nouveau_dossier(nom)?;
    let base = Database::create(dossier.join("store.redb"))?;
    {
        let transaction = base.begin_write()?;
        {
            let mut table = transaction.open_table(TABLE)?;
            for (cle, valeur) in entrees {
                table.insert(cle.as_str(), valeur.as_slice())?;
            }
        }
        transaction.commit()?;
    }
    let transaction = base.begin_read()?;
    let table = transaction.open_table(TABLE)?;
    let mut octets_lus = 0;
    for (cle, _) in entrees {
        if let Some(valeur) = table.get(cle.as_str())? {
            octets_lus += valeur.value().len();
        }
    }
    drop(table);
    drop(transaction);
    drop(base);
    effacer_dossier(&dossier)?;
    Ok(octets_lus)
}

#[cfg(feature = "rocksdb")]
fn rocksdb_ecriture(nom: &str, entrees: &[(String, Vec<u8>)]) -> Resultat<u64> {
    use rocksdb::{DB, Options, WriteOptions};

    let dossier = nouveau_dossier(nom)?;
    let mut options = Options::default();
    options.create_if_missing(true);
    options.set_write_buffer_size(64 * 1024 * 1024);
    let base = DB::open(&options, &dossier)?;
    let mut ecriture = WriteOptions::default();
    ecriture.set_sync(true);
    for (cle, valeur) in entrees {
        base.put_opt(cle.as_bytes(), valeur, &ecriture)?;
    }
    let taille = base.latest_sequence_number();
    drop(base);
    let octets = fs::metadata(&dossier)?.len();
    effacer_dossier(&dossier)?;
    Ok(octets.max(taille))
}

#[cfg(feature = "rocksdb")]
fn rocksdb_lecture(nom: &str, entrees: &[(String, Vec<u8>)]) -> Resultat<usize> {
    use rocksdb::{DB, Options};

    let dossier = nouveau_dossier(nom)?;
    let mut options = Options::default();
    options.create_if_missing(true);
    let base = DB::open(&options, &dossier)?;
    for (cle, valeur) in entrees {
        base.put(cle.as_bytes(), valeur)?;
    }
    let instantane = base.snapshot();
    let mut octets_lus = 0;
    for (cle, _) in entrees {
        if let Some(valeur) = instantane.get(cle.as_bytes())? {
            octets_lus += valeur.len();
        }
    }
    drop(instantane);
    drop(base);
    effacer_dossier(&dossier)?;
    Ok(octets_lus)
}

fn mesurer(c: &mut Criterion) {
    let petites: Vec<_> = (0..PETITES_VERSIONS)
        .map(|i| (cle(i), valeur_fixe(i, 256)))
        .collect();
    let grosses: Vec<_> = (0..GROS_EQUIPEMENTS)
        .map(|i| (cle(i), valeur_fixe(i, LIGNES_PAR_CONFIG * 64)))
        .collect();
    let mut groupe = c.benchmark_group("stockage");
    groupe.sample_size(10);
    groupe.bench_function("S1/redb_1000_versions_courtes", |b| {
        b.iter(|| match redb_ecriture("s1-redb", black_box(&petites)) {
            Ok(taille) => black_box(taille),
            Err(erreur) => {
                eprintln!("échec S1 redb : {erreur}");
                0
            }
        });
    });
    groupe.bench_function("S2/redb_100_configs_50000_lignes", |b| {
        b.iter(|| match redb_ecriture("s2-redb", black_box(&grosses)) {
            Ok(taille) => black_box(taille),
            Err(erreur) => {
                eprintln!("échec S2 redb : {erreur}");
                0
            }
        });
    });
    groupe.bench_function("S3/redb_lecture_historique_10000", |b| {
        b.iter(|| match redb_lecture("s3-redb", black_box(&petites)) {
            Ok(octets) => black_box(octets),
            Err(erreur) => {
                eprintln!("échec S3 redb : {erreur}");
                0
            }
        });
    });
    groupe.bench_function("S4/redb_recherche_et_parcours", |b| {
        b.iter(|| match redb_lecture("s4-redb", black_box(&petites)) {
            Ok(octets) => black_box(octets),
            Err(erreur) => {
                eprintln!("échec S4 redb : {erreur}");
                0
            }
        });
    });
    groupe.bench_function("S5/redb_ouverture_inventaire_10000", |b| {
        b.iter(|| match redb_lecture("s5-redb", black_box(&petites)) {
            Ok(octets) => black_box(octets),
            Err(erreur) => {
                eprintln!("échec S5 redb : {erreur}");
                0
            }
        });
    });
    groupe.bench_function("S6/redb_taille_apres_1000_versions", |b| {
        b.iter(|| match redb_ecriture("s6-redb", black_box(&petites)) {
            Ok(taille) => black_box(taille),
            Err(erreur) => {
                eprintln!("échec S6 redb : {erreur}");
                0
            }
        });
    });
    #[cfg(feature = "rocksdb")]
    {
        for (id, charge) in [
            ("S1/1000_versions_courtes", &petites),
            ("S2/100_configs_50000_lignes", &grosses),
        ] {
            groupe.bench_with_input(
                criterion::BenchmarkId::new("rocksdb", id),
                charge,
                |b, charge| {
                    b.iter(
                        || match rocksdb_ecriture("rocksdb-write", black_box(charge)) {
                            Ok(taille) => black_box(taille),
                            Err(erreur) => {
                                eprintln!("échec {id} : {erreur}");
                                0
                            }
                        },
                    );
                },
            );
        }
        for id in [
            "S3/lecture_historique_10000",
            "S4/recherche_et_parcours",
            "S5/ouverture_inventaire_10000",
        ] {
            groupe.bench_function(criterion::BenchmarkId::new("rocksdb", id), |b| {
                b.iter(
                    || match rocksdb_lecture("rocksdb-read", black_box(&petites)) {
                        Ok(octets) => black_box(octets),
                        Err(erreur) => {
                            eprintln!("échec {id} : {erreur}");
                            0
                        }
                    },
                );
            });
        }
    }
    groupe.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(std::time::Duration::from_secs(1)).measurement_time(std::time::Duration::from_secs(3));
    targets = mesurer
}
criterion_main!(benches);
