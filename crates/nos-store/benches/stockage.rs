//! Mesures déterministes des opérations S1 à S7 du banc J2.
//! NOS_STOCKAGE_SCENARIO=gros active les volumes nocturnes; défaut: petit.

use std::cell::RefCell;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use criterion::{BatchSize, Criterion, criterion_group};
use redb::{Database, ReadableDatabase, TableDefinition};
use std::hint::black_box;

const TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("charge");
fn s1_commits() -> usize {
    if gros() { 10_000 } else { 1_000 }
}
const S3_VERSIONS: usize = 10_000;
const S5_FICHES: usize = 10_000;
const S6_PETITES: usize = 10_000;
static ID: AtomicU64 = AtomicU64::new(0);
static DIR_INFO_ONCE: Once = Once::new();
type R<T> = Result<T, Box<dyn Error>>;

struct Fixture<T> {
    path: PathBuf,
    db: Option<T>,
}
impl<T> Fixture<T> {
    fn new(path: PathBuf, db: T) -> Self {
        Self { path, db: Some(db) }
    }
}
impl<T> Drop for Fixture<T> {
    fn drop(&mut self) {
        drop(self.db.take());
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn gros() -> bool {
    std::env::var("NOS_STOCKAGE_SCENARIO").as_deref() == Ok("gros")
}
fn equipements() -> usize {
    if gros() { 1_000 } else { 100 }
}
fn versions() -> usize {
    if gros() { 100_000 } else { S3_VERSIONS }
}
fn dir(label: &str) -> R<PathBuf> {
    let n = ID.fetch_add(1, Ordering::Relaxed);
    let root = std::env::var_os("NOS_STOCKAGE_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    fs::create_dir_all(&root)?;
    let root = root.canonicalize()?;
    let mount_type = fs_type_for(&root)?;
    if mount_type == "tmpfs" {
        return Err(format!(
            "NOS_STOCKAGE_DIR {} est sur tmpfs; choisir un système de fichiers durable",
            root.display()
        )
        .into());
    }
    let base = root.join("nos-stockage-wp218");
    fs::create_dir_all(&base)?;
    let p = base.join(format!(
        "nos-store-wp218-{}-{label}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&p)?;
    DIR_INFO_ONCE.call_once(|| eprintln!("STOCKAGE_DIR_ROOT {} fs={mount_type}", base.display()));
    Ok(p)
}
fn fs_type_for(path: &Path) -> R<String> {
    let mounts = fs::read_to_string("/proc/mounts")?;
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let mount = fields[1].replace("\\040", " ");
        let mount_path = Path::new(&mount);
        if path.starts_with(mount_path) && best.as_ref().is_none_or(|(len, _)| mount.len() > *len) {
            best = Some((mount.len(), fields[2].to_owned()));
        }
    }
    best.map(|(_, fs)| fs)
        .ok_or_else(|| format!("système de fichiers introuvable pour {}", path.display()).into())
}
fn clean(p: &Path) -> R<()> {
    fs::remove_dir_all(p)?;
    Ok(())
}
fn value(i: usize, size: usize) -> Vec<u8> {
    (0..size)
        .map(|j| ((i.wrapping_mul(31).wrapping_add(j)) % 251) as u8)
        .collect()
}
fn random_value(seed: u64, item: usize, size: usize) -> Vec<u8> {
    let mut out = vec![0; size];
    fill_random(seed, item, &mut out);
    out
}
fn random_64(seed: u64, item: usize) -> [u8; 64] {
    let mut out = [0; 64];
    fill_random(seed, item, &mut out);
    out
}
fn fill_random(seed: u64, item: usize, out: &mut [u8]) {
    let mut state = seed ^ (item as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut word = state;
        word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        word ^= word >> 31;
        let bytes = word.to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}
trait MoteurCleValeur {
    fn longueur_cle(&self, key: &str) -> R<usize>;
    fn total_prefixe(&self, prefix: &str) -> R<usize>;
    fn version_au_plus_tard(&self, instant_ms: u64) -> R<usize>;
}
impl MoteurCleValeur for Database {
    fn longueur_cle(&self, key: &str) -> R<usize> {
        let tx = self.begin_read()?;
        let table = tx.open_table(TABLE)?;
        Ok(table.get(key)?.map(|v| v.value().len()).unwrap_or(0))
    }
    fn total_prefixe(&self, prefix: &str) -> R<usize> {
        let tx = self.begin_read()?;
        let table = tx.open_table(TABLE)?;
        let mut total = 0;
        for entry in table.range(prefix..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(prefix) {
                break;
            }
            total += key.value().len() + value.value().len();
        }
        Ok(total)
    }
    fn version_au_plus_tard(&self, instant_ms: u64) -> R<usize> {
        let tx = self.begin_read()?;
        let table = tx.open_table(TABLE)?;
        let borne = format!("instant/{instant_ms:013}/\u{10ffff}");
        let mut version = 0;
        for entry in table.range("instant/"..=borne.as_str())? {
            let (_, value) = entry?;
            version = usize::from_le_bytes(value.value().try_into()?);
        }
        Ok(version)
    }
}
#[cfg(feature = "rocksdb")]
impl MoteurCleValeur for rocksdb::DB {
    fn longueur_cle(&self, key: &str) -> R<usize> {
        Ok(self.get(key)?.map(|v| v.len()).unwrap_or(0))
    }
    fn total_prefixe(&self, prefix: &str) -> R<usize> {
        let mut total = 0;
        for item in self.iterator(rocksdb::IteratorMode::From(
            prefix.as_bytes(),
            rocksdb::Direction::Forward,
        )) {
            let (key, value) = item?;
            if !key.starts_with(prefix.as_bytes()) {
                break;
            }
            total += key.len() + value.len();
        }
        Ok(total)
    }
    fn version_au_plus_tard(&self, instant_ms: u64) -> R<usize> {
        let borne = format!("instant/{:013}/\u{10ffff}", instant_ms);
        let mut iter = self.iterator(rocksdb::IteratorMode::From(
            borne.as_bytes(),
            rocksdb::Direction::Reverse,
        ));
        match iter.next() {
            Some(item) => {
                let (key, value) = item?;
                if !key.starts_with(b"instant/") {
                    return Ok(0);
                }
                Ok(usize::from_le_bytes(value.as_ref().try_into()?))
            }
            None => Ok(0),
        }
    }
}
fn redb_new(p: &Path, cache_mio: usize) -> R<Database> {
    let mut b = redb::Builder::new();
    b.set_cache_size(cache_mio * 1024 * 1024);
    Ok(b.create(p.join("store.redb"))?)
}
fn reporter_s1(moteur: &str, durees: &mut [Duration], duree_totale: Duration) {
    durees.sort_unstable();
    let p50 = durees[durees.len() / 2].as_nanos();
    let p99 = durees[(durees.len() * 99 / 100).min(durees.len() - 1)].as_nanos();
    let debit = durees.len() as f64 / duree_totale.as_secs_f64();
    eprintln!(
        "MESURE S1 {moteur} scenario={} commits={} p50_ns={p50} p99_ns={p99} commits_par_seconde={debit:.2}",
        if gros() { "gros" } else { "petit" },
        durees.len()
    );
}
fn s1_redb(cache: usize) -> R<()> {
    let p = dir("s1-redb")?;
    let db = redb_new(&p, cache)?;
    let mut durees = Vec::with_capacity(s1_commits());
    let debut = Instant::now();
    for c in 0..s1_commits() {
        let debut_commit = Instant::now();
        let tx = db.begin_write()?;
        for leaf in 0..5 {
            let key = format!("equipement/00001/version/{c:010}/feuille/{leaf}");
            {
                let mut t = tx.open_table(TABLE)?;
                t.insert(key.as_str(), value(c + leaf, 64).as_slice())?;
            }
        }
        tx.commit()?;
        durees.push(debut_commit.elapsed());
    }
    reporter_s1("redb", &mut durees, debut.elapsed());
    drop(db);
    clean(&p)
}
fn s2_redb(cache: usize) -> R<()> {
    let p = dir("s2-redb")?;
    let db = redb_new(&p, cache)?;
    let val = value(218, 64);
    for e in 0..equipements() {
        let tx = db.begin_write()?;
        {
            let mut t = tx.open_table(TABLE)?;
            for row in 0..50_000 {
                let key = format!("equipement/{e:05}/ligne/{row:05}");
                t.insert(key.as_str(), val.as_slice())?;
            }
        }
        tx.commit()?;
    }
    drop(db);
    clean(&p)
}
fn seed_history_redb(p: &Path, count: usize, cache: usize) -> R<Database> {
    let db = redb_new(p, cache)?;
    let tx = db.begin_write()?;
    {
        let mut table = tx.open_table(TABLE)?;
        for v in 0..count {
            let instant_key = format!(
                "instant/{:013}/version",
                1_700_000_000_000u64 + (v * 2) as u64
            );
            table.insert(instant_key.as_str(), v.to_le_bytes().as_slice())?;
            for leaf in ["description", "enabled", "mtu", "speed", "admin-status"] {
                let key = format!(
                    "version/{v:010}/equipement/00001/chemin/interfaces/interface[name=eth0]/{leaf}"
                );
                table.insert(key.as_str(), value(v, 128).as_slice())?;
            }
            let history_key =
                format!("historique_chemin/interfaces/interface[name=eth0]/description/{v:010}");
            table.insert(history_key.as_str(), value(v, 128).as_slice())?;
            let key = format!("version/{v:010}/equipement/00001/chemin/system/hostname");
            table.insert(key.as_str(), value(v + 1, 128).as_slice())?;
        }
    }
    tx.commit()?;
    Ok(db)
}
fn read_history<M: MoteurCleValeur>(db: &M, age: usize, count: usize) -> R<usize> {
    let key = format!(
        "version/{:010}/equipement/00001/chemin/interfaces/interface[name=eth0]/description",
        count.saturating_sub(age.max(1))
    );
    db.longueur_cle(&key)
}
fn search_history<M: MoteurCleValeur>(db: &M, count: usize) -> R<usize> {
    let instant = 1_700_000_000_000u64 + (count as u64) + 1;
    let version = db.version_au_plus_tard(instant)?;
    let prefix = "historique_chemin/interfaces/interface[name=eth0]/description/";
    Ok(version + db.total_prefixe(prefix)?)
}
fn seed_path_history_redb(db: &Database, count: usize) -> R<()> {
    let tx = db.begin_write()?;
    {
        let mut table = tx.open_table(TABLE)?;
        for v in 0..count {
            let key =
                format!("historique_chemin/interfaces/interface[name=eth0]/description/{v:010}");
            table.insert(key.as_str(), value(v, 128).as_slice())?;
        }
    }
    tx.commit()?;
    Ok(())
}
fn seed_inventory_redb(p: &Path, cache: usize) -> R<Database> {
    let db = redb_new(p, cache)?;
    let tx = db.begin_write()?;
    {
        let mut t = tx.open_table(TABLE)?;
        for i in 0..S5_FICHES {
            let key = format!("inventaire/{i:05}");
            t.insert(key.as_str(), value(i, 256).as_slice())?;
        }
    }
    tx.commit()?;
    Ok(db)
}
fn open_inventory_redb(p: &Path, cache: usize) -> R<usize> {
    let mut b = redb::Builder::new();
    b.set_cache_size(cache * 1024 * 1024);
    let db = b.open(p.join("store.redb"))?;
    let tx = db.begin_read()?;
    let t = tx.open_table(TABLE)?;
    let mut n = 0;
    for entry in t.range("inventaire/"..)? {
        let (k, v) = entry?;
        if k.value().starts_with("inventaire/") {
            n += v.value().len();
        } else {
            break;
        }
    }
    Ok(n)
}
fn s6_redb(cache: usize) -> R<(PathBuf, u64, Duration)> {
    let debut = Instant::now();
    let p = dir("s6-redb")?;
    let db = redb_new(&p, cache)?;
    for e in 0..equipements() {
        let tx = db.begin_write()?;
        {
            let mut t = tx.open_table(TABLE)?;
            for row in 0..50_000 {
                let key = format!("grosse/{e:05}/{row:05}");
                t.insert(key.as_str(), random_64(218, e * 50_000 + row).as_slice())?;
            }
        }
        tx.commit()?;
    }
    {
        let tx = db.begin_write()?;
        {
            let mut t = tx.open_table(TABLE)?;
            for i in 0..S6_PETITES {
                let key = format!("petite/{i:010}");
                t.insert(key.as_str(), random_value(219, i, 256).as_slice())?;
            }
        }
        tx.commit()?;
    }
    let bytes = fs::metadata(p.join("store.redb"))?.len();
    drop(db);
    Ok((p, bytes, debut.elapsed()))
}
fn vmhwm_kib() -> R<u64> {
    let s = fs::read_to_string("/proc/self/status")?;
    let l = s
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .ok_or("VmHWM absent")?;
    Ok(l.split_whitespace()
        .nth(1)
        .ok_or("VmHWM invalide")?
        .parse()?)
}
#[cfg(feature = "rocksdb")]
fn rocks_options(cache: usize) -> rocksdb::Options {
    let mut options = rocksdb::Options::default();
    options.create_if_missing(true);
    // Budget comparable à redb : deux buffers max, chacun à un quart, plus 50 % de cache.
    options.set_max_write_buffer_number(2);
    options.set_write_buffer_size((cache / 4) * 1024 * 1024);
    let mut block = rocksdb::BlockBasedOptions::default();
    block.set_block_cache(&rocksdb::Cache::new_lru_cache((cache / 2) * 1024 * 1024));
    options.set_block_based_table_factory(&block);
    options
}
#[cfg(feature = "rocksdb")]
fn s1_rocks(cache: usize) -> R<()> {
    use rocksdb::{DB, WriteOptions};
    let p = dir("s1-rocks")?;
    let db = DB::open(&rocks_options(cache), &p)?;
    let mut w = WriteOptions::default();
    w.set_sync(true);
    let mut durees = Vec::with_capacity(s1_commits());
    let debut = Instant::now();
    for c in 0..s1_commits() {
        let debut_commit = Instant::now();
        let mut b = rocksdb::WriteBatch::default();
        for leaf in 0..5 {
            b.put(
                format!("equipement/00001/version/{c:010}/feuille/{leaf}"),
                value(c + leaf, 64),
            );
        }
        db.write_opt(b, &w)?;
        durees.push(debut_commit.elapsed());
    }
    reporter_s1("rocksdb", &mut durees, debut.elapsed());
    drop(db);
    clean(&p)
}
#[cfg(feature = "rocksdb")]
fn s2_rocks(cache: usize) -> R<()> {
    use rocksdb::{DB, WriteOptions};
    let p = dir("s2-rocks")?;
    let db = DB::open(&rocks_options(cache), &p)?;
    let val = value(218, 64);
    let mut w = WriteOptions::default();
    w.set_sync(true);
    for e in 0..equipements() {
        let mut b = rocksdb::WriteBatch::default();
        for row in 0..50_000 {
            b.put(format!("equipement/{e:05}/ligne/{row:05}"), val.as_slice());
        }
        db.write_opt(b, &w)?;
    }
    drop(db);
    clean(&p)
}
#[cfg(feature = "rocksdb")]
fn s6_rocks(cache: usize) -> R<(PathBuf, u64, Duration)> {
    let debut = Instant::now();
    use rocksdb::{DB, WriteOptions};
    let p = dir("s6-rocks")?;
    let db = DB::open(&rocks_options(cache), &p)?;
    let mut w = WriteOptions::default();
    w.set_sync(true);
    for e in 0..equipements() {
        let mut b = rocksdb::WriteBatch::default();
        for row in 0..50_000 {
            b.put(
                format!("grosse/{e:05}/{row:05}"),
                random_64(218, e * 50_000 + row),
            );
        }
        db.write_opt(b, &w)?;
    }
    for i in 0..S6_PETITES {
        db.put_opt(format!("petite/{i:010}"), random_value(219, i, 256), &w)?;
    }
    drop(db);
    let bytes = dir_size(&p)?;
    Ok((p, bytes, debut.elapsed()))
}
#[cfg(feature = "rocksdb")]
fn dir_size(p: &Path) -> R<u64> {
    let mut n = 0;
    for e in fs::read_dir(p)? {
        let e = e?;
        if e.file_type()?.is_file() {
            n += e.metadata()?.len();
        }
    }
    Ok(n)
}
#[cfg(feature = "rocksdb")]
fn rocks_put(db: &rocksdb::DB, key: &str, value: &[u8]) -> R<()> {
    db.put(key, value)?;
    Ok(())
}
#[cfg(feature = "rocksdb")]
fn seed_history_rocks(p: &Path, count: usize, cache: usize) -> R<rocksdb::DB> {
    let db = rocksdb::DB::open(&rocks_options(cache), p)?;
    let mut batch = rocksdb::WriteBatch::default();
    for v in 0..count {
        batch.put(
            format!(
                "instant/{:013}/version",
                1_700_000_000_000u64 + (v * 2) as u64
            ),
            v.to_le_bytes(),
        );
        batch.put(
            format!(
                "version/{v:010}/equipement/00001/chemin/interfaces/interface[name=eth0]/description"
            ),
            value(v, 128),
        );
        for leaf in ["enabled", "mtu", "speed", "admin-status"] {
            batch.put(
                format!(
                    "version/{v:010}/equipement/00001/chemin/interfaces/interface[name=eth0]/{leaf}"
                ),
                value(v, 128),
            );
        }
        batch.put(
            format!("version/{v:010}/equipement/00001/chemin/system/hostname"),
            value(v + 1, 128),
        );
    }
    db.write(batch)?;
    Ok(db)
}
#[cfg(feature = "rocksdb")]
fn seed_path_history_rocks(db: &rocksdb::DB, count: usize) -> R<()> {
    let mut batch = rocksdb::WriteBatch::default();
    for v in 0..count {
        batch.put(
            format!("historique_chemin/interfaces/interface[name=eth0]/description/{v:010}"),
            value(v, 128),
        );
    }
    db.write(batch)?;
    Ok(())
}
#[cfg(feature = "rocksdb")]
fn seed_inventory_rocks(p: &Path, cache: usize) -> R<rocksdb::DB> {
    let db = rocksdb::DB::open(&rocks_options(cache), p)?;
    for i in 0..S5_FICHES {
        rocks_put(&db, &format!("inventaire/{i:05}"), &value(i, 256))?;
    }
    Ok(db)
}
#[cfg(feature = "rocksdb")]
fn open_inventory_rocks(p: &Path, cache: usize) -> R<usize> {
    let db = rocksdb::DB::open(&rocks_options(cache), p)?;
    let mut n = 0;
    for item in db.iterator(rocksdb::IteratorMode::From(
        b"inventaire/",
        rocksdb::Direction::Forward,
    )) {
        let (k, v) = item?;
        if !k.starts_with(b"inventaire/") {
            break;
        }
        n += k.len() + v.len();
    }
    Ok(n)
}

#[allow(clippy::unwrap_used, clippy::expect_used)]
fn mesurer(c: &mut Criterion) {
    let filtre_historique = std::env::args().any(|arg| arg == "S3" || arg == "S4");
    let mut g = c.benchmark_group(format!(
        "stockage/{}",
        if gros() { "gros" } else { "petit" }
    ));
    g.sample_size(10);
    g.bench_function(
        format!("S1/redb_{}_commits_5_feuilles", s1_commits()),
        |b| {
            b.iter(|| {
                s1_redb(64).expect("S1 redb");
                black_box(())
            })
        },
    );
    g.bench_function("S2/redb_50k_lignes_par_equipement", |b| {
        b.iter(|| {
            s2_redb(64).expect("S2 redb");
            black_box(())
        })
    });
    let ages = if gros() {
        [1, 1_000, 50_000, versions()]
    } else {
        [1, 100, 5_000, versions()]
    };
    for age in ages {
        let name = format!("S3/redb_lecture_version_age_{age}");
        g.bench_function(name, |b| {
            let p = dir("s3-redb").unwrap();
            let db = seed_history_redb(&p, versions(), 64).unwrap();
            let fixture = Fixture::new(p, db);
            b.iter(|| {
                black_box(read_history(fixture.db.as_ref().unwrap(), age, versions()).unwrap())
            });
        });
    }
    g.bench_function("S3/redb_reouverture_froide", |b| {
        let p = dir("s3-cold-redb").unwrap();
        drop(seed_history_redb(&p, versions(), 64).unwrap());
        let fixture = Fixture::new(p, ());
        let ouvert = RefCell::new(None);
        b.iter_batched(
            || {
                drop(ouvert.borrow_mut().take());
                fixture.path.clone()
            },
            |path| {
                let db = redb::Builder::new()
                    .set_cache_size(64 * 1024 * 1024)
                    .open(path.join("store.redb"))
                    .unwrap();
                black_box(read_history(&db, 1, versions()).unwrap());
                *ouvert.borrow_mut() = Some(db);
            },
            BatchSize::PerIteration,
        );
        drop(ouvert);
    });
    g.bench_function("S4/redb_recherche_instant_et_chemin", |b| {
        let p = dir("s4-redb").unwrap();
        let db = seed_history_redb(&p, versions(), 64).unwrap();
        seed_path_history_redb(&db, versions()).unwrap();
        let fixture = Fixture::new(p, db);
        b.iter(|| black_box(search_history(fixture.db.as_ref().unwrap(), versions()).unwrap()));
    });
    g.bench_function("S5/redb_ouverture_inventaire_10000", |b| {
        let p = dir("s5-redb").unwrap();
        drop(seed_inventory_redb(&p, 64).unwrap());
        let fixture = Fixture::new(p, ());
        b.iter(|| black_box(open_inventory_redb(&fixture.path, 64).unwrap()));
    });
    if !filtre_historique {
        let (s6_redb_path, s6_redb_bytes, s6_redb_build) = s6_redb(64).unwrap();
        eprintln!(
            "MESURE S6 redb scenario={} grosses={} petites={} taille_octets={} construction_ms={:.3}",
            if gros() { "gros" } else { "petit" },
            equipements(),
            S6_PETITES,
            s6_redb_bytes,
            s6_redb_build.as_secs_f64() * 1000.0
        );
        g.bench_function("S6/redb_octets_disque", |b| {
            b.iter(|| black_box(fs::metadata(s6_redb_path.join("store.redb")).unwrap().len()))
        });
        clean(&s6_redb_path).unwrap();
    }
    #[cfg(feature = "rocksdb")]
    {
        g.bench_function(
            format!("S1/rocksdb_{}_commits_5_feuilles", s1_commits()),
            |b| {
                b.iter(|| {
                    s1_rocks(64).expect("S1 RocksDB");
                    black_box(())
                })
            },
        );
        g.bench_function("S2/rocksdb_50k_lignes_par_equipement", |b| {
            b.iter(|| {
                s2_rocks(64).expect("S2 RocksDB");
                black_box(())
            })
        });
        for age in ages {
            let name = format!("S3/rocksdb_lecture_version_age_{age}");
            g.bench_function(name, |b| {
                let p = dir("s3-rocks").unwrap();
                let db = seed_history_rocks(&p, versions(), 64).unwrap();
                let fixture = Fixture::new(p, db);
                b.iter(|| {
                    black_box(read_history(fixture.db.as_ref().unwrap(), age, versions()).unwrap())
                });
            });
        }
        g.bench_function("S3/rocksdb_reouverture_froide", |b| {
            let p = dir("s3-cold-rocks").unwrap();
            drop(seed_history_rocks(&p, versions(), 64).unwrap());
            let fixture = Fixture::new(p, ());
            let ouvert = RefCell::new(None);
            b.iter_batched(
                || {
                    drop(ouvert.borrow_mut().take());
                    fixture.path.clone()
                },
                |path| {
                    let db = rocksdb::DB::open(&rocks_options(64), path).unwrap();
                    black_box(read_history(&db, 1, versions()).unwrap());
                    *ouvert.borrow_mut() = Some(db);
                },
                BatchSize::PerIteration,
            );
            drop(ouvert);
        });
        g.bench_function("S4/rocksdb_recherche_instant_et_chemin", |b| {
            let p = dir("s4-rocks").unwrap();
            let db = seed_history_rocks(&p, versions(), 64).unwrap();
            seed_path_history_rocks(&db, versions()).unwrap();
            let fixture = Fixture::new(p, db);
            b.iter(|| black_box(search_history(fixture.db.as_ref().unwrap(), versions()).unwrap()));
        });
        g.bench_function("S5/rocksdb_ouverture_inventaire_10000", |b| {
            let p = dir("s5-rocks").unwrap();
            drop(seed_inventory_rocks(&p, 64).unwrap());
            let fixture = Fixture::new(p, ());
            b.iter(|| black_box(open_inventory_rocks(&fixture.path, 64).unwrap()));
        });
        if !filtre_historique {
            let (s6_rocks_path, s6_rocks_bytes, s6_rocks_build) = s6_rocks(64).unwrap();
            eprintln!(
                "MESURE S6 rocksdb scenario={} grosses={} petites={} taille_octets={} construction_ms={:.3}",
                if gros() { "gros" } else { "petit" },
                equipements(),
                S6_PETITES,
                s6_rocks_bytes,
                s6_rocks_build.as_secs_f64() * 1000.0
            );
            g.bench_function("S6/rocksdb_octets_disque", |b| {
                b.iter(|| black_box(dir_size(&s6_rocks_path).unwrap()))
            });
            clean(&s6_rocks_path).unwrap();
        }
    }
    g.finish();
}
criterion_group! { name=benches; config=Criterion::default().warm_up_time(std::time::Duration::from_secs(1)).measurement_time(std::time::Duration::from_secs(3)); targets=mesurer }

#[allow(clippy::unwrap_used, clippy::expect_used)]
fn main() {
    if let Ok(spec) = std::env::var("NOS_WP218_HWM_CHILD") {
        let mut parts = spec.split(':');
        let op = parts.next().unwrap_or("");
        let cache = parts
            .next()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(64);
        let result = match op {
            "S2" => {
                #[cfg(feature = "rocksdb")]
                {
                    s2_rocks(cache)
                }
                #[cfg(not(feature = "rocksdb"))]
                {
                    s2_redb(cache)
                }
            }
            "S5" => {
                let p = dir("s7-child").unwrap();
                #[cfg(feature = "rocksdb")]
                let prep = seed_inventory_rocks(&p, cache).map(drop);
                #[cfg(not(feature = "rocksdb"))]
                let prep = seed_inventory_redb(&p, cache).map(drop);
                prep.and_then(|_| {
                    #[cfg(feature = "rocksdb")]
                    let _ = open_inventory_rocks(&p, cache)?;
                    #[cfg(not(feature = "rocksdb"))]
                    let _ = open_inventory_redb(&p, cache)?;
                    clean(&p)
                })
            }
            _ => Err("opération S7 inconnue".into()),
        };
        if let Err(error) = result {
            eprintln!("S7 child error: {error}");
            std::process::exit(2);
        }
        let h = vmhwm_kib().unwrap_or(0);
        println!(
            "{} {} {}",
            if cfg!(feature = "rocksdb") {
                "rocksdb"
            } else {
                "redb"
            },
            op,
            h
        );
        return;
    }
    let filtre_court = std::env::args().any(|arg| arg == "S1" || arg == "S3" || arg == "S4");
    if !filtre_court {
        for cache in [64, 256] {
            for op in ["S2", "S5"] {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .env("NOS_WP218_HWM_CHILD", format!("{op}:{cache}"))
                    .output()
                    .unwrap();
                if !output.status.success() {
                    eprintln!(
                        "S7 enfant en échec: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                    std::process::exit(2);
                }
                let text = String::from_utf8_lossy(&output.stdout);
                let mut words = text.split_whitespace();
                let motor = words.next().unwrap_or("?");
                let operation = words.next().unwrap_or(op);
                let hwm = words.next().unwrap_or("0");
                eprintln!(
                    "MESURE S7 {motor} scenario={} operation={operation} cache_mio={cache} vmhwm_kio={hwm}",
                    if gros() { "gros" } else { "petit" }
                );
            }
        }
    }
    benches();
}
