//! Tests d'acceptation (WP212T) : historique de `nos-store` consultable dans le temps (quelle
//! version à tel instant, quels commits entre deux dates, par auteur, par équipement, qui a changé
//! tel chemin).
//!
//! Les signatures et les règles viennent du contrat J2 `WP202-contrat-j2-store.md` (§2) et des
//! signatures de `crates/nos-store/src/history_log.rs` ; là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir le rapport). Les heures sont choisies par le test : le
//! magasin ne lit jamais l'horloge. Le module YANG est inventé pour ces tests.
//!
//! Chaque test s'exécute sur le `Store` et sur un `Snapshot` pris après les écritures (les deux
//! doivent répondre pareil, contrat §2.2).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step};
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::SchemasProvider;
use nos_store::history_log::{
    PathChange, LogFilter, TimeFilter, ChangeNature, CommitSummary,
};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Snapshot, Store, NewCommit,
    CommitNumber, StoreOptions,
};
use nos_yang::context::{ContextBuilder, YangContext, SchemaFingerprint, FormatSource};

const EXAMPLE_ST: &str = r#"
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

fn succeeded<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(EXAMPLE_ST, FormatSource::Yang),
            "module de test",
        );
        Arc::new(succeeded(b.compile(), "compilation du schéma de test"))
    }))
}

fn cur_path(text: &str) -> DataPath {
    succeeded(DataPath::parse(text), text)
}

fn id(name: &str) -> DeviceId {
    succeeded(DeviceId::new(name), name)
}

fn n(x: u64) -> CommitNumber {
    CommitNumber(x)
}

fn h(x: u64) -> Timestamp {
    Timestamp(x)
}

/// Chemin d'une feuille d'une interface.
fn leaf(name: &str, leaf: &str) -> String {
    format!("/ex-st:conf/interface[name='{name}']/{leaf}")
}

/// Config de test : une liste d'interfaces `(name, description, mtu)` ; une chaîne vide veut dire
/// « feuille absente ».
fn cfg(interfaces: &[(&str, &str, &str)]) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (name, description, mtu) in interfaces {
        let entry = format!("/ex-st:conf/interface[name='{name}']");
        succeeded(a.create(&cur_path(&entry)), "créer l'interface");
        if !description.is_empty() {
            succeeded(
                a.define_text(&cur_path(&leaf(name, "description")), description),
                "description",
            );
        }
        if !mtu.is_empty() {
            succeeded(a.define_text(&cur_path(&leaf(name, "mtu")), mtu), "mtu");
        }
    }
    a
}

fn number_list(l: &[CommitSummary]) -> Vec<u64> {
    l.iter().map(|r| r.number_value.0).collect()
}

fn path_numbers(l: &[PathChange]) -> Vec<u64> {
    l.iter().map(|c| c.commit.number_value.0).collect()
}

/// Dossier temporaire unique, supprimé à la fin du test (même en cas d'échec).
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let number_value = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "nos-store-wp212t-temps-{}-{number_value}-{name}",
            std::process::id()
        ));
        succeeded(std::fs::create_dir_all(&path), "création du dossier");
        Folder(path)
    }

    fn base(&self) -> PathBuf {
        self.0.join("base.redb")
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// État du modèle (oracle) : ce que le test a écrit.
#[derive(Default)]
struct State {
    trees: BTreeMap<String, DataTree>,
    versions: BTreeMap<String, u64>,
    records: BTreeSet<String>,
    summaries: Vec<CommitSummary>,
}

/// Magasin de test et modèle de ce qui y a été écrit. L'état est dans un `RefCell` pour pouvoir
/// écrire pendant qu'un `Snapshot` emprunte le magasin.
struct Bench {
    store: Store,
    folder: Option<Folder>,
    state: RefCell<State>,
}

impl Bench {
    fn in_memory() -> Bench {
        Bench {
            store: succeeded(Store::in_memory(), "magasin en mémoire"),
            folder: None,
            state: RefCell::new(State::default()),
        }
    }

    fn file(name: &str) -> Bench {
        let folder = Folder::new(name);
        let store = succeeded(
            Store::open(&folder.base(), StoreOptions::default()),
            "ouverture",
        );
        Bench {
            store,
            folder: Some(folder),
            state: RefCell::new(State::default()),
        }
    }

    /// Ferme le magasin puis le rouvre sur le même fichier.
    fn reopen(&mut self) {
        let path = match &self.folder {
            Some(d) => d.base(),
            None => panic!("magasin en mémoire : pas de fichier"),
        };
        let _old = std::mem::replace(
            &mut self.store,
            succeeded(Store::in_memory(), "magasin de remplacement"),
        );
        drop(_old);
        self.store = succeeded(
            Store::open(&path, StoreOptions::default()),
            "réouverture",
        );
    }

    fn record(
        &self,
        author: &str,
        message: &str,
        timestamp: u64,
        changes: Vec<DeviceChange>,
        devices: &[&str],
    ) -> u64 {
        let mut state = self.state.borrow_mut();
        let expected = state.summaries.len() as u64 + 1;
        let number_value = succeeded(
            self.store.validate_commit(NewCommit {
                author: author.to_owned(),
                message: message.to_owned(),
                timestamp: h(timestamp),
                changes,
            }),
            "valider_commit",
        );
        if number_value != n(expected) {
            panic!("numéro rendu {number_value}, attendu {expected}");
        }
        let mut sorted_entries: Vec<DeviceId> = devices.iter().map(|e| id(e)).collect();
        sorted_entries.sort();
        sorted_entries.dedup();
        state.summaries.push(CommitSummary {
            number_value,
            author: author.to_owned(),
            timestamp: h(timestamp),
            message: message.to_owned(),
            devices: sorted_entries,
        });
        expected
    }

    /// Commit qui amène chaque équipement donné à la config donnée (fiche créée au besoin).
    fn write(
        &self,
        author: &str,
        message: &str,
        timestamp: u64,
        targets: &[(&str, DataTree)],
    ) -> u64 {
        let mut changes = Vec::new();
        let mut names = Vec::new();
        {
            let mut state = self.state.borrow_mut();
            let number_value = state.summaries.len() as u64 + 1;
            for (e, target) in targets {
                if !state.records.contains(*e) {
                    changes.push(DeviceChange::Record {
                        device: id(e),
                        record: Some(format!("fiche {e}").into_bytes()),
                    });
                    state.records.insert((*e).to_owned());
                }
                let empty = DataTree::new(ctx());
                let prior = state.trees.get(*e).unwrap_or(&empty);
                let difference = succeeded(diff(prior, target), "différence");
                changes.push(DeviceChange::Config {
                    device: id(e),
                    base: state.versions.get(*e).copied().map(CommitNumber),
                    difference,
                });
                state.versions.insert((*e).to_owned(), number_value);
                state.trees.insert((*e).to_owned(), target.clone());
                names.push(*e);
            }
        }
        self.record(author, message, timestamp, changes, &names)
    }

    /// Commit qui ne change que la fiche (remplacée) de l'équipement.
    fn only_record(&self, author: &str, message: &str, timestamp: u64, e: &str) -> u64 {
        let changes = vec![DeviceChange::Record {
            device: id(e),
            record: Some(format!("fiche {e} remplacée").into_bytes()),
        }];
        self.state.borrow_mut().records.insert(e.to_owned());
        self.record(author, message, timestamp, changes, &[e])
    }

    /// Commit qui retire la fiche (et donc la config) de l'équipement.
    fn remove(&self, author: &str, message: &str, timestamp: u64, e: &str) -> u64 {
        let changes = vec![DeviceChange::Record {
            device: id(e),
            record: None,
        }];
        {
            let mut state = self.state.borrow_mut();
            state.records.remove(e);
            state.versions.remove(e);
            state.trees.remove(e);
        }
        self.record(author, message, timestamp, changes, &[e])
    }

    /// Commit qui change la config de `modified` ET retire `removes`, en un seul commit.
    fn modify_and_remove(
        &self,
        author: &str,
        message: &str,
        timestamp: u64,
        modified: (&str, DataTree),
        removes: &str,
    ) -> u64 {
        let (e, target) = modified;
        let mut changes = Vec::new();
        {
            let mut state = self.state.borrow_mut();
            let number_value = state.summaries.len() as u64 + 1;
            let empty = DataTree::new(ctx());
            let prior = state.trees.get(e).unwrap_or(&empty);
            let difference = succeeded(diff(prior, &target), "différence");
            changes.push(DeviceChange::Config {
                device: id(e),
                base: state.versions.get(e).copied().map(CommitNumber),
                difference,
            });
            changes.push(DeviceChange::Record {
                device: id(removes),
                record: None,
            });
            state.versions.insert(e.to_owned(), number_value);
            state.trees.insert(e.to_owned(), target);
            state.records.remove(removes);
            state.versions.remove(removes);
            state.trees.remove(removes);
        }
        self.record(author, message, timestamp, changes, &[e, removes])
    }

    /// Commit sans changement (comme les marqueurs de M4).
    fn blank(&self, author: &str, message: &str, timestamp: u64) -> u64 {
        self.record(author, message, timestamp, Vec::new(), &[])
    }

    /// Résumé attendu du commit `number_value` (tel qu'écrit par le test).
    fn summary(&self, number_value: u64) -> CommitSummary {
        match self.state.borrow().summaries.get(number_value as usize - 1) {
            Some(r) => r.clone(),
            None => panic!("commit {number_value} jamais écrit"),
        }
    }

    fn chg(&self, number_value: u64, nature: ChangeNature) -> PathChange {
        PathChange {
            commit: self.summary(number_value),
            nature,
        }
    }

    /// Trois commits de `r1` : alice à 100, bob à 200, alice à 300.
    fn three_commits(&self) {
        self.write("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
        self.write("bob", "deux", 200, &[("r1", cfg(&[("eth0", "b", "")]))]);
        self.write(
            "alice",
            "trois",
            300,
            &[("r1", cfg(&[("eth0", "b", ""), ("eth1", "c", "")]))],
        );
    }
}

/// Les fonctions de recherche, communes au `Store` et à l'`Snapshot`.
trait Source {
    fn version_a(&self, t: u64) -> Result<Option<CommitNumber>, StorageError>;
    fn versions_between(&self, f: &TimeFilter) -> Result<Vec<CommitSummary>, StorageError>;
    fn version_for(&self, e: &str, t: u64) -> Result<Option<CommitNumber>, StorageError>;
    fn read_version_a(&self, e: &str, t: u64) -> Result<Option<DataTree>, StorageError>;
    fn history_path(
        &self,
        e: &str,
        path: &DataPath,
        f: &TimeFilter,
    ) -> Result<Vec<PathChange>, StorageError>;
    fn schema_version(&self, e: &str, number: u64) -> Result<Option<SchemaFingerprint>, StorageError>;
}

macro_rules! impl_source {
    ($t:ty) => {
        impl Source for $t {
            fn version_a(&self, t: u64) -> Result<Option<CommitNumber>, StorageError> {
                <$t>::version_a(self, h(t))
            }
            fn versions_between(&self, f: &TimeFilter) -> Result<Vec<CommitSummary>, StorageError> {
                <$t>::versions_between(self, f)
            }
            fn version_for(
                &self,
                e: &str,
                t: u64,
            ) -> Result<Option<CommitNumber>, StorageError> {
                <$t>::version_for(self, &id(e), h(t))
            }
            fn read_version_a(
                &self,
                e: &str,
                t: u64,
            ) -> Result<Option<DataTree>, StorageError> {
                <$t>::read_version_a(self, &id(e), h(t), &ctx())
            }
            fn history_path(
                &self,
                e: &str,
                path: &DataPath,
                f: &TimeFilter,
            ) -> Result<Vec<PathChange>, StorageError> {
                let schemas = ctx();
                let provider: &dyn SchemasProvider = &schemas;
                <$t>::history_path(self, &id(e), path, f, provider)
            }
            fn schema_version(
                &self,
                e: &str,
                number: u64,
            ) -> Result<Option<SchemaFingerprint>, StorageError> {
                <$t>::fingerprint_schema_version(self, &id(e), n(number))
            }
        }
    };
}

impl_source!(Store);
impl_source!(Snapshot<'_>);

/// Exécute `f` sur le magasin, puis sur un instantané pris maintenant.
fn on_both(bench: &Bench, f: impl Fn(&dyn Source)) {
    f(&bench.store);
    let view = succeeded(bench.store.reading(), "instantané");
    f(&view);
}

fn va(s: &dyn Source, t: u64) -> Option<u64> {
    succeeded(s.version_a(t), "version_a").map(|v| v.0)
}

fn between(s: &dyn Source, f: &TimeFilter) -> Vec<u64> {
    number_list(&succeeded(s.versions_between(f), "versions_entre"))
}

fn everything() -> TimeFilter {
    TimeFilter::default()
}

/// Tout ce que les recherches répondent, pour comparer avant et après réouverture.
#[derive(Debug, PartialEq)]
struct Summary {
    version_a: Vec<Option<CommitNumber>>,
    between: Vec<Vec<CommitSummary>>,
    purpose: Vec<Option<CommitNumber>>,
    read_items: Vec<Option<usize>>,
    path: Vec<Vec<PathChange>>,
}

fn summary(s: &dyn Source) -> Summary {
    let instants = [0u64, 99, 100, 150, 200, 250, 300, 400, u64::MAX];
    let filters = [
        everything(),
        TimeFilter {
            author: Some("alice".to_owned()),
            ..TimeFilter::default()
        },
        TimeFilter {
            since: Some(h(100)),
            until: Some(h(200)),
            ..TimeFilter::default()
        },
        TimeFilter {
            limit: Some(2),
            ..TimeFilter::default()
        },
    ];
    Summary {
        version_a: instants
            .iter()
            .map(|t| succeeded(s.version_a(*t), "version_a"))
            .collect(),
        between: filters
            .iter()
            .map(|f| succeeded(s.versions_between(f), "versions_entre"))
            .collect(),
        purpose: instants
            .iter()
            .map(|t| succeeded(s.version_for("r1", *t), "version_a_pour"))
            .collect(),
        read_items: instants
            .iter()
            .map(|t| succeeded(s.read_version_a("r1", *t), "lire_version_a").map(|a| a.size()))
            .collect(),
        path: [leaf("eth0", "description"), "/ex-st:conf".to_owned()]
            .iter()
            .map(|c| {
                succeeded(
                    s.history_path("r1", &cur_path(c), &everything()),
                    "historique_chemin",
                )
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------------------------
// version_a
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn time_version_before_first() {
    let bench = Bench::in_memory();
    // Journal vide : aucune version.
    assert_eq!(va(&bench.store, 5), None);
    bench.three_commits();
    on_both(&bench, |s| {
        assert_eq!(va(s, 99), None);
        assert_eq!(va(s, 0), None);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_version_at_equal_timestamp() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        assert_eq!(va(s, 100), Some(1));
        assert_eq!(va(s, 200), Some(2));
        assert_eq!(va(s, 300), Some(3));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_version_between_two_commits() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        assert_eq!(va(s, 101), Some(1));
        assert_eq!(va(s, 150), Some(1));
        assert_eq!(va(s, 199), Some(1));
        assert_eq!(va(s, 299), Some(2));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_version_after_last() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        assert_eq!(va(s, 301), Some(3));
        assert_eq!(va(s, 310), Some(3));
        assert_eq!(va(s, u64::MAX), Some(3));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_version_at_same_instant() {
    let bench = Bench::in_memory();
    bench.write("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "deux", 200, &[("r1", cfg(&[("eth0", "b", "")]))]);
    bench.write("bob", "trois", 200, &[("r1", cfg(&[("eth0", "c", "")]))]);
    bench.write("bob", "quatre", 300, &[("r1", cfg(&[("eth0", "d", "")]))]);
    on_both(&bench, |s| {
        // À heure égale, le plus grand numéro gagne.
        assert_eq!(va(s, 200), Some(3));
        assert_eq!(va(s, 250), Some(3));
        assert_eq!(va(s, 199), Some(1));
        assert_eq!(va(s, 300), Some(4));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_version_decreasing_timestamps() {
    // Écrit hors M4 (qui force des heures croissantes) : J1 n'interdit rien, la règle reste
    // « plus grand numéro dont l'heure est <= instant ».
    let bench = Bench::in_memory();
    for (i, time) in [10u64, 20, 30, 80, 100, 90].iter().enumerate() {
        let d = format!("d{i}");
        bench.write("alice", "c", *time, &[("r1", cfg(&[("eth0", &d, "")]))]);
    }
    on_both(&bench, |s| {
        assert_eq!(va(s, 95), Some(6));
        assert_eq!(va(s, 100), Some(6));
        assert_eq!(va(s, 90), Some(6));
        assert_eq!(va(s, 89), Some(4));
        assert_eq!(va(s, 79), Some(3));
        assert_eq!(va(s, 9), None);
    });
}

// ---------------------------------------------------------------------------------------------
// versions_entre
// ---------------------------------------------------------------------------------------------

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn time_versions_between_included_bounds() {
    let bench = Bench::in_memory();
    bench.three_commits();
    // Deux commits de plus à l'heure 300 (les bornes se comptent par heure, pas par numéro).
    bench.write("bob", "quatre", 300, &[("r1", cfg(&[("eth0", "z", "")]))]);
    on_both(&bench, |s| {
        let f = |since: Option<u64>, until: Option<u64>| TimeFilter {
            since: since.map(h),
            until: until.map(h),
            ..TimeFilter::default()
        };
        // Les deux bornes sont incluses, du plus récent au plus ancien.
        assert_eq!(between(s, &f(Some(100), Some(200))), vec![2, 1]);
        assert_eq!(between(s, &f(Some(101), Some(200))), vec![2]);
        assert_eq!(between(s, &f(Some(100), Some(199))), vec![1]);
        assert_eq!(between(s, &f(Some(101), Some(199))), Vec::<u64>::new());
        assert_eq!(between(s, &f(Some(200), Some(200))), vec![2]);
        assert_eq!(between(s, &f(Some(300), Some(300))), vec![4, 3]);
        // Une seule borne, ou aucune.
        assert_eq!(between(s, &f(Some(201), None)), vec![4, 3]);
        assert_eq!(between(s, &f(None, Some(199))), vec![1]);
        assert_eq!(between(s, &f(None, None)), vec![4, 3, 2, 1]);
        // Intervalle à l'envers.
        let r = s.versions_between(&f(Some(200), Some(100)));
        assert!(matches!(
            r,
            Err(StorageError::InstantInvalid { since, until })
                if since == h(200) && until == h(100)
        ));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_versions_between_author_filter() {
    let bench = Bench::in_memory();
    bench.three_commits(); // alice, bob, alice
    on_both(&bench, |s| {
        let by = |a: &str| TimeFilter {
            author: Some(a.to_owned()),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &by("alice")), vec![3, 1]);
        assert_eq!(between(s, &by("bob")), vec![2]);
        // Inconnu, vide ou d'une autre casse : liste vide, sans erreur.
        assert_eq!(between(s, &by("carole")), Vec::<u64>::new());
        assert_eq!(between(s, &by("")), Vec::<u64>::new());
        assert_eq!(between(s, &by("Alice")), Vec::<u64>::new());
        // Le filtre d'auteur se combine avec les bornes.
        let f = TimeFilter {
            author: Some("alice".to_owned()),
            since: Some(h(150)),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &f), vec![3]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_versions_between_device_filter() {
    let bench = Bench::in_memory();
    bench.write("alice", "r1", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "r2", 200, &[("r2", cfg(&[("eth0", "a", "")]))]);
    bench.write(
        "alice",
        "les deux",
        300,
        &[
            ("r1", cfg(&[("eth0", "b", "")])),
            ("r2", cfg(&[("eth0", "b", "")])),
        ],
    );
    bench.only_record("alice", "fiche r1", 400, "r1");
    on_both(&bench, |s| {
        let purpose = |e: &str| TimeFilter {
            device: Some(id(e)),
            ..TimeFilter::default()
        };
        // Config ou fiche : les deux comptent.
        assert_eq!(between(s, &purpose("r1")), vec![4, 3, 1]);
        assert_eq!(between(s, &purpose("r2")), vec![3, 2]);
        assert_eq!(between(s, &purpose("r9")), Vec::<u64>::new());
        let all = succeeded(s.versions_between(&everything()), "versions_entre");
        assert_eq!(all[1].devices, vec![id("r1"), id("r2")]);
        // Avec une borne de temps.
        let f = TimeFilter {
            device: Some(id("r1")),
            until: Some(h(300)),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &f), vec![3, 1]);
    });
}

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn time_versions_between_pagination_without_duplicate() {
    let bench = Bench::in_memory();
    for i in 1..=25u64 {
        let d = format!("d{i}");
        let author = if i % 2 == 1 { "alice" } else { "bob" };
        bench.write(
            author,
            "c",
            1000 + i * 10,
            &[("r1", cfg(&[("eth0", &d, "")]))],
        );
    }
    on_both(&bench, |s| {
        // Pages de 7 avec le curseur `prior` = numéro du dernier commit de la page précédente.
        let mut pages: Vec<Vec<u64>> = Vec::new();
        let mut prior: Option<CommitNumber> = None;
        for _ in 0..10 {
            let f = TimeFilter {
                limit: Some(7),
                prior,
                ..TimeFilter::default()
            };
            let page = between(s, &f);
            match page.last() {
                Some(last) => prior = Some(n(*last)),
                None => break,
            }
            pages.push(page);
        }
        let sizes: Vec<usize> = pages.iter().map(Vec::len).collect();
        assert_eq!(sizes, vec![7, 7, 7, 4]);
        let reunion: Vec<u64> = pages.concat();
        let expected: Vec<u64> = (1..=25).rev().collect();
        assert_eq!(reunion, expected);
        // `prior` est exclu ; un curseur au-delà du dernier commit ne borne rien.
        let f = |a: u64| TimeFilter {
            prior: Some(n(a)),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &f(1)), Vec::<u64>::new());
        assert_eq!(between(s, &f(0)), Vec::<u64>::new());
        assert_eq!(between(s, &f(3)), vec![2, 1]);
        assert_eq!(between(s, &f(1000)), expected);
        // La limite s'applique après les autres filtres.
        let alice = TimeFilter {
            author: Some("alice".to_owned()),
            limit: Some(5),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &alice), vec![25, 23, 21, 19, 17]);
        let page_alice = TimeFilter {
            author: Some("alice".to_owned()),
            limit: Some(3),
            prior: Some(n(19)),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &page_alice), vec![17, 15, 13]);
    });
}

// exigence: NSO-CLI-AFFICHAGE-06
#[test]
fn time_versions_between_zero_limit() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        let zero = TimeFilter {
            limit: Some(0),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &zero), Vec::<u64>::new());
        let zero_author = TimeFilter {
            limit: Some(0),
            author: Some("alice".to_owned()),
            since: Some(h(1)),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &zero_author), Vec::<u64>::new());
        let one = TimeFilter {
            limit: Some(1),
            ..TimeFilter::default()
        };
        assert_eq!(between(s, &one), vec![3]);
    });
}

// ---------------------------------------------------------------------------------------------
// version_a_pour, lire_version_a
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn time_version_for_device() {
    let bench = Bench::in_memory();
    bench.write("alice", "1", 10, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "2", 20, &[("r2", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "3", 30, &[("r2", cfg(&[("eth0", "b", "")]))]);
    bench.write("alice", "4", 40, &[("r1", cfg(&[("eth0", "b", "")]))]);
    on_both(&bench, |s| {
        let purpose = |e: &str, t: u64| succeeded(s.version_for(e, t), "version_a_pour").map(|v| v.0);
        assert_eq!(purpose("r1", 30), Some(1));
        assert_eq!(purpose("r1", 40), Some(4));
        assert_eq!(purpose("r1", 39), Some(1));
        assert_eq!(purpose("r1", 9), None);
        assert_eq!(purpose("r2", 30), Some(3));
        assert_eq!(purpose("r2", 29), Some(2));
        assert_eq!(purpose("r2", 19), None);
        assert_eq!(purpose("r2", u64::MAX), Some(3));
        // Équipement inconnu : `None`, sans erreur.
        assert_eq!(purpose("r9", 40), None);
    });
}

// exigence: BRIEF-SIG-3, RFC8342-5.1.3-MUST-2
#[test]
fn time_read_version_at_other_changed_devices() {
    let bench = Bench::in_memory();
    let x = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    bench.write("alice", "r1", 100, &[("r1", x.clone())]);
    bench.write("alice", "r2", 200, &[("r2", cfg(&[("eth0", "z", "")]))]);
    on_both(&bench, |s| {
        // `r1` n'est pas touché au commit 2 : sa config est celle du commit 1, contenu exact.
        let read_data = succeeded(s.read_version_a("r1", 200), "lire_version_a");
        assert_eq!(read_data.as_ref(), Some(&x));
        let read_t1 = succeeded(s.read_version_a("r1", 100), "lire_version_a");
        assert_eq!(read_t1.as_ref(), Some(&x));
        let read_after = succeeded(s.read_version_a("r1", u64::MAX), "lire_version_a");
        assert_eq!(read_after.as_ref(), Some(&x));
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_read_version_at_no_config() {
    let bench = Bench::in_memory();
    bench.write("alice", "r2", 100, &[("r2", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "r1", 200, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.remove("alice", "retrait", 300, "r1");
    on_both(&bench, |s| {
        let read_data = |e: &str, t: u64| succeeded(s.read_version_a(e, t), "lire_version_a");
        // Avant le premier commit, et avant l'ajout de `r1` (un commit existe pourtant).
        assert_eq!(read_data("r1", 50), None);
        assert_eq!(va(s, 100), Some(1));
        assert_eq!(read_data("r1", 100), None);
        // Présent entre l'ajout et le retrait.
        assert!(read_data("r1", 200).is_some());
        assert!(read_data("r1", 299).is_some());
        // Après le retrait.
        assert_eq!(read_data("r1", 300), None);
        assert_eq!(read_data("r1", u64::MAX), None);
        // `r2` n'a pas bougé, et un inconnu n'a jamais de config.
        assert!(read_data("r2", u64::MAX).is_some());
        assert_eq!(read_data("r9", 300), None);
    });
}

// ---------------------------------------------------------------------------------------------
// historique_chemin
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_creation_modification() {
    let bench = Bench::in_memory();
    bench.write("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    // Commit 2 : une autre interface, la feuille suivie ne bouge pas.
    bench.write(
        "bob",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "a", ""), ("eth1", "x", "")]))],
    );
    bench.write(
        "alice",
        "trois",
        300,
        &[("r1", cfg(&[("eth0", "b", ""), ("eth1", "x", "")]))],
    );
    on_both(&bench, |s| {
        let l = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth0", "description")), &everything()),
            "historique_chemin",
        );
        // Plus récent d'abord, avec auteur, date et message de chaque commit.
        assert_eq!(
            l,
            vec![
                bench.chg(3, ChangeNature::Modification),
                bench.chg(1, ChangeNature::Creation),
            ]
        );
        assert_eq!(l[0].commit.author, "alice");
        assert_eq!(l[0].commit.timestamp, h(300));
        assert_eq!(l[1].commit.message, "un");
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_never_changed() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        // La feuille `mtu` n'a jamais existé ; `eth1` n'existe pas avant le commit 3.
        let never = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth0", "mtu")), &everything()),
            "historique_chemin",
        );
        assert!(never.is_empty());
        // Un chemin valide mais absent partout : liste vide, sans erreur.
        let absent = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth7", "description")), &everything()),
            "historique_chemin",
        );
        assert!(absent.is_empty());
        // `eth1` n'a changé qu'une fois (création au commit 3).
        let eth1 = succeeded(
            s.history_path("r1", &cur_path("/ex-st:conf/interface[name='eth1']"), &everything()),
            "historique_chemin",
        );
        assert_eq!(eth1, vec![bench.chg(3, ChangeNature::Creation)]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_deletion() {
    let bench = Bench::in_memory();
    bench.write(
        "alice",
        "un",
        100,
        &[("r1", cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]))],
    );
    bench.write(
        "alice",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "")]))],
    );
    bench.write("bob", "trois", 300, &[("r1", cfg(&[("eth1", "b", "")]))]);
    on_both(&bench, |s| {
        let entry = "/ex-st:conf/interface[name='eth0']";
        let l = succeeded(
            s.history_path("r1", &cur_path(entry), &everything()),
            "historique_chemin",
        );
        // Création au 1, modification d'un descendant au 2, suppression au 3.
        assert_eq!(
            l,
            vec![
                bench.chg(3, ChangeNature::Deletion),
                bench.chg(2, ChangeNature::Modification),
                bench.chg(1, ChangeNature::Creation),
            ]
        );
        // Une feuille du sous-arbre supprimé : créée au 1, modifiée au 2, supprimée au 3.
        let leaf_d = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth0", "description")), &everything()),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&leaf_d), vec![3, 2, 1]);
        assert_eq!(leaf_d[0].nature, ChangeNature::Deletion);
        // Le frère `eth1` n'a pas bougé après sa création.
        let eth1 = succeeded(
            s.history_path("r1", &cur_path("/ex-st:conf/interface[name='eth1']"), &everything()),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&eth1), vec![1]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_descendant_count() {
    let bench = Bench::in_memory();
    bench.write("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "1500")]))]);
    bench.write(
        "alice",
        "deux",
        200,
        &[("r1", cfg(&[("eth0", "b", "1500")]))],
    );
    bench.write(
        "alice",
        "trois",
        300,
        &[("r1", cfg(&[("eth0", "b", "1501")]))],
    );
    on_both(&bench, |s| {
        let history = |path: &DataPath| {
            path_numbers(&succeeded(
                s.history_path("r1", path, &everything()),
                "historique_chemin",
            ))
        };
        // Le parent voit tous les commits où un descendant a changé.
        assert_eq!(
            history(&cur_path("/ex-st:conf/interface[name='eth0']")),
            vec![3, 2, 1]
        );
        assert_eq!(history(&cur_path("/ex-st:conf")), vec![3, 2, 1]);
        // Le chemin vide désigne toute la config.
        assert_eq!(history(&DataPath::root()), vec![3, 2, 1]);
        // Une feuille ne voit pas les changements de sa sœur.
        assert_eq!(history(&cur_path(&leaf("eth0", "description"))), vec![2, 1]);
        assert_eq!(history(&cur_path(&leaf("eth0", "mtu"))), vec![3, 1]);
        let l = succeeded(
            s.history_path("r1", &cur_path("/ex-st:conf/interface[name='eth0']"), &everything()),
            "historique_chemin",
        );
        assert_eq!(l[0].nature, ChangeNature::Modification);
    });
}

// exigence: NSO-TXN-ROLLBACK-03
#[test]
fn time_history_path_author_and_date() {
    let bench = Bench::in_memory();
    bench.write(
        "alice",
        "premier",
        1_000,
        &[("r1", cfg(&[("eth0", "a", "")]))],
    );
    bench.write("bob", "second", 2_000, &[("r1", cfg(&[("eth0", "b", "")]))]);
    bench.write(
        "alice",
        "troisième",
        3_000,
        &[("r1", cfg(&[("eth0", "c", "")]))],
    );
    on_both(&bench, |s| {
        let path = leaf("eth0", "description");
        let l = succeeded(
            s.history_path("r1", &cur_path(&path), &everything()),
            "historique_chemin",
        );
        let expected: Vec<(&str, u64, &str)> = vec![
            ("alice", 3_000, "troisième"),
            ("bob", 2_000, "second"),
            ("alice", 1_000, "premier"),
        ];
        let lu: Vec<(&str, u64, &str)> = l
            .iter()
            .map(|c| {
                (
                    c.commit.author.as_str(),
                    c.commit.timestamp.0,
                    c.commit.message.as_str(),
                )
            })
            .collect();
        assert_eq!(lu, expected);
        assert_eq!(l[0].commit.devices, vec![id("r1")]);
        // Le filtre agit sur l'historique du chemin : auteur, bornes, limite, curseur.
        let by_bob = TimeFilter {
            author: Some("bob".to_owned()),
            ..TimeFilter::default()
        };
        let lb = succeeded(
            s.history_path("r1", &cur_path(&path), &by_bob),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&lb), vec![2]);
        let bound = TimeFilter {
            since: Some(h(1_500)),
            until: Some(h(2_500)),
            ..TimeFilter::default()
        };
        let lt = succeeded(
            s.history_path("r1", &cur_path(&path), &bound),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&lt), vec![2]);
        let page = TimeFilter {
            limit: Some(1),
            prior: Some(n(3)),
            ..TimeFilter::default()
        };
        let lp = succeeded(
            s.history_path("r1", &cur_path(&path), &page),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&lp), vec![2]);
        // `filter.device` est ignoré : le paramètre `device` prime.
        let other = TimeFilter {
            device: Some(id("r2")),
            ..TimeFilter::default()
        };
        let current = succeeded(
            s.history_path("r1", &cur_path(&path), &other),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&current), vec![3, 2, 1]);
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_unknown_device() {
    let bench = Bench::in_memory();
    bench.three_commits();
    on_both(&bench, |s| {
        // Sans fiche : liste vide, sans erreur (comme `log`).
        let l = succeeded(
            s.history_path("r9", &cur_path(&leaf("eth0", "description")), &everything()),
            "historique_chemin",
        );
        assert!(l.is_empty());
        let zero = TimeFilter {
            limit: Some(0),
            ..TimeFilter::default()
        };
        let lz = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth0", "description")), &zero),
            "historique_chemin",
        );
        assert!(lz.is_empty());
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_device_removal() {
    let bench = Bench::in_memory();
    bench.write("alice", "un", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.remove("bob", "deux", 200, "r1");
    on_both(&bench, |s| {
        // Après le retrait, l'empreinte de la branche vaut `None` : c'est une suppression.
        let l = succeeded(
            s.history_path("r1", &cur_path("/ex-st:conf/interface[name='eth0']"), &everything()),
            "historique_chemin",
        );
        assert_eq!(
            l,
            vec![
                bench.chg(2, ChangeNature::Deletion),
                bench.chg(1, ChangeNature::Creation),
            ]
        );
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_other_device() {
    let bench = Bench::in_memory();
    bench.write(
        "alice",
        "un",
        100,
        &[
            ("r1", cfg(&[("eth0", "a", "")])),
            ("r2", cfg(&[("eth0", "a", "")])),
        ],
    );
    bench.modify_and_remove("bob", "deux", 200, ("r1", cfg(&[("eth0", "b", "")])), "r2");
    on_both(&bench, |s| {
        // Le retrait de `r2` dans le même commit n'entre pas dans l'historique de `r1`.
        let l = succeeded(
            s.history_path("r1", &cur_path("/ex-st:conf/interface[name='eth0']"), &everything()),
            "historique_chemin",
        );
        assert_eq!(
            l,
            vec![
                bench.chg(2, ChangeNature::Modification),
                bench.chg(1, ChangeNature::Creation),
            ]
        );
    });
}

// exigence: BRIEF-SIG-3
#[test]
fn time_history_path_errors() {
    let bench = Bench::in_memory();
    bench.three_commits();
    // `parse` refuse un premier pas sans module : on construit le chemin à la main.
    let without_module = DataPath::from_steps(vec![
        Step::simple(None, "conf"),
        Step::simple(None, "interface"),
    ]);
    on_both(&bench, |s| {
        // Chemin non normalisé (le premier pas n'a pas son module) : `InvalidPath`.
        let r = s.history_path("r1", &without_module, &everything());
        assert!(matches!(r, Err(StorageError::InvalidPath { .. })));
        // Même ordre de contrôle pour un équipement inconnu (le chemin est contrôlé d'abord).
        let r = s.history_path("r9", &without_module, &everything());
        assert!(matches!(r, Err(StorageError::InvalidPath { .. })));
        // Intervalle à l'envers : `InstantInvalid`, avant tout contrôle de chemin.
        let reverse = TimeFilter {
            since: Some(h(200)),
            until: Some(h(100)),
            ..TimeFilter::default()
        };
        let r = s.history_path("r1", &without_module, &reverse);
        assert!(matches!(r, Err(StorageError::InstantInvalid { .. })));
        let r = s.history_path("r1", &cur_path(&leaf("eth0", "description")), &reverse);
        assert!(matches!(r, Err(StorageError::InstantInvalid { .. })));
    });
}

// ---------------------------------------------------------------------------------------------
// métadonnées, réouverture, instantané, lecture seule, marqueurs, schéma
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TXN-ROLLBACK-08, NSO-TXN-ROLLBACK-03
#[test]
fn time_metadata_reread_identical() {
    let message =
        "mise en service\ndeuxième ligne\n\n  avec des espaces \ntransaction 00000000000000aa";
    let mut bench = Bench::file("meta");
    bench.write(
        "alice",
        message,
        1_700_000_000_123,
        &[("r1", cfg(&[("eth0", "a", "")]))],
    );
    let expected = CommitSummary {
        number_value: n(1),
        author: "alice".to_owned(),
        timestamp: h(1_700_000_000_123),
        message: message.to_owned(),
        devices: vec![id("r1")],
    };
    let verify = |bench: &Bench| {
        on_both(bench, |s| {
            let l = succeeded(s.versions_between(&everything()), "versions_entre");
            assert_eq!(l, vec![expected.clone()]);
            let c = succeeded(
                s.history_path("r1", &cur_path(&leaf("eth0", "description")), &everything()),
                "historique_chemin",
            );
            assert_eq!(
                c,
                vec![PathChange {
                    commit: expected.clone(),
                    nature: ChangeNature::Creation,
                }]
            );
        });
        // Le journal de J1 dit la même chose.
        let j = succeeded(
            bench.store.log(&LogFilter::default()),
            "journal J1",
        );
        assert_eq!(j, vec![expected.clone()]);
    };
    verify(&bench);
    bench.reopen();
    verify(&bench);
}

// exigence: BRIEF-TECH-8
#[test]
fn time_after_reopening_same_responses() {
    let mut bench = Bench::file("reouverture");
    bench.three_commits();
    let prior = summary(&bench.store);
    // Le bilan n'est pas vide : il fixe les réponses attendues, pas seulement leur stabilité.
    assert_eq!(
        prior.version_a,
        vec![
            None,
            None,
            Some(n(1)),
            Some(n(1)),
            Some(n(2)),
            Some(n(2)),
            Some(n(3)),
            Some(n(3)),
            Some(n(3)),
        ]
    );
    assert_eq!(number_list(&prior.between[0]), vec![3, 2, 1]);
    assert_eq!(number_list(&prior.between[1]), vec![3, 1]);
    assert_eq!(number_list(&prior.between[2]), vec![2, 1]);
    assert_eq!(number_list(&prior.between[3]), vec![3, 2]);
    assert_eq!(path_numbers(&prior.path[0]), vec![2, 1]);
    let view = succeeded(bench.store.reading(), "instantané");
    assert_eq!(summary(&view), prior);
    drop(view);
    bench.reopen();
    assert_eq!(summary(&bench.store), prior);
    let view = succeeded(bench.store.reading(), "instantané");
    assert_eq!(summary(&view), prior);
    // Le contenu relu à l'instant 250 est la config du commit 2.
    let read_data = succeeded(
        bench.store.read_version_a(&id("r1"), h(250), &ctx()),
        "lire",
    );
    assert_eq!(read_data, Some(cfg(&[("eth0", "b", "")])));
}

// exigence: BRIEF-TECH-8
#[test]
fn time_coherent_snapshot() {
    let bench = Bench::in_memory();
    bench.three_commits();
    let view = succeeded(bench.store.reading(), "instantané");
    let prior = summary(&view);
    // Un commit écrit après la prise de l'instantané lui est invisible.
    bench.write(
        "carole",
        "quatre",
        400,
        &[("r1", cfg(&[("eth0", "z", "")]))],
    );
    assert_eq!(summary(&view), prior);
    assert_eq!(va(&view, 500), Some(3));
    assert_eq!(between(&view, &everything()), vec![3, 2, 1]);
    let read_data = succeeded(view.read_version_a(&id("r1"), h(500), &ctx()), "lire");
    assert_eq!(read_data, Some(cfg(&[("eth0", "b", ""), ("eth1", "c", "")])));
    // Le magasin, lui, voit le nouveau commit.
    assert_eq!(va(&bench.store, 500), Some(4));
    assert_eq!(between(&bench.store, &everything()), vec![4, 3, 2, 1]);
    assert_ne!(summary(&bench.store), prior);
}

// exigence: BRIEF-TECH-8
#[test]
fn time_no_write() {
    let bench = Bench::in_memory();
    bench.three_commits();
    let last = succeeded(bench.store.last_commit(), "dernier_commit");
    let log = succeeded(bench.store.log(&LogFilter::default()), "journal");
    let records = succeeded(bench.store.records(), "fiches");
    let prior = summary(&bench.store);
    on_both(&bench, |s| {
        let _ = summary(s);
        let _ = s.schema_version("r1", 1);
        let _ = s.versions_between(&TimeFilter {
            since: Some(h(10)),
            until: Some(h(5)),
            ..TimeFilter::default()
        });
    });
    assert_eq!(
        succeeded(bench.store.last_commit(), "dernier_commit"),
        last
    );
    assert_eq!(last, Some(n(3)));
    assert_eq!(
        succeeded(bench.store.log(&LogFilter::default()), "journal"),
        log
    );
    assert_eq!(succeeded(bench.store.records(), "fiches"), records);
    assert_eq!(summary(&bench.store), prior);
}

// exigence: BRIEF-SIG-3
#[test]
fn time_visible_markers() {
    let bench = Bench::in_memory();
    bench.write("alice", "réel", 100, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.blank("systeme", "marqueur un", 200);
    bench.blank("systeme", "marqueur deux", 300);
    bench.write("bob", "réel", 400, &[("r1", cfg(&[("eth0", "b", "")]))]);
    on_both(&bench, |s| {
        // Les marqueurs sont rendus et comptés : le masquage est du ressort de la CLI.
        let l = succeeded(s.versions_between(&everything()), "versions_entre");
        assert_eq!(number_list(&l), vec![4, 3, 2, 1]);
        assert!(l[1].devices.is_empty() && l[2].devices.is_empty());
        assert_eq!(l[1].message, "marqueur deux");
        assert_eq!(va(s, 250), Some(2));
        assert_eq!(va(s, 300), Some(3));
        assert_eq!(
            between(
                s,
                &TimeFilter {
                    author: Some("systeme".to_owned()),
                    ..TimeFilter::default()
                }
            ),
            vec![3, 2]
        );
        // Aucun marqueur dans l'historique d'un chemin : aucune branche n'a changé.
        let c = succeeded(
            s.history_path("r1", &cur_path(&leaf("eth0", "description")), &everything()),
            "historique_chemin",
        );
        assert_eq!(path_numbers(&c), vec![4, 1]);
        // Ni dans `version_for` : ils ne touchent aucun équipement.
        assert_eq!(succeeded(s.version_for("r1", 350), "pour"), Some(n(1)));
    });
}

// exigence: BRIEF-SIG-3, BRIEF-TECH-7
#[test]
fn time_fingerprint_schema_version() {
    let bench = Bench::in_memory();
    bench.write("alice", "r2", 100, &[("r2", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "r1", 200, &[("r1", cfg(&[("eth0", "a", "")]))]);
    bench.write("alice", "r2 bis", 300, &[("r2", cfg(&[("eth0", "b", "")]))]);
    on_both(&bench, |s| {
        let fingerprint = ctx().fingerprint();
        let schema = |e: &str, number: u64| succeeded(s.schema_version(e, number), "schema_version");
        // Schéma de la config à la version (même si le commit ne touche pas l'équipement).
        assert_eq!(schema("r1", 2), Some(fingerprint));
        assert_eq!(schema("r1", 3), Some(fingerprint));
        assert_eq!(schema("r2", 1), Some(fingerprint));
        // Pas de config à cette version : `None`, sans schéma demandé.
        assert_eq!(schema("r1", 1), None);
        assert_eq!(schema("r9", 3), None);
        // Version inconnue : `UnknownCommit`, même pour un équipement inconnu.
        for (e, number) in [("r1", 0u64), ("r1", 4), ("r9", 0), ("r9", 4)] {
            let r = s.schema_version(e, number);
            assert!(matches!(
                r,
                Err(StorageError::UnknownCommit { number_value }) if number_value == n(number)
            ));
        }
    });
}
