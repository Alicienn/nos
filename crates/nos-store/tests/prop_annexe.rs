//! Propriétés (WP325T) : annexes du magasin (`nos-store`). Un `BTreeMap` en mémoire sert d'oracle.
//! Peu de cas par propriété : chaque cas ouvre un magasin en mémoire.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::{
    RecordedAnnex, RecordedCommit, LogEntry, decode_entry_with_annexes,
    encode_entry_with_annexes,
};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const T_STORE: &str = r#"
module t-annexe {
  yang-version 1.1; namespace "urn:nos:test:annexe"; prefix ta;
  container systeme {
    leaf nom-hote { type string; }
  }
}
"#;

const KEYS: [&str; 5] = [
    "a",
    "service_memoire/a",
    "service_memoire//l3vpn:vpn[name='v1']",
    "é",
    "x y",
];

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
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module de test",
        );
        Arc::new(succeeded(b.compile(), "compilation du module de test"))
    }))
}

fn id(text: &str) -> DeviceId {
    succeeded(DeviceId::new(text), "identifiant d'équipement")
}

fn tree(host: &str) -> DataTree {
    let mut a = DataTree::new(ctx());
    let c = succeeded(
        DataPath::parse("/t-annexe:systeme/nom-hote"),
        "chemin",
    );
    succeeded(a.define_text(&c, host), "feuille");
    a
}

fn commit(changes: Vec<DeviceChange>) -> NewCommit {
    NewCommit {
        author: "alice".to_owned(),
        message: "prop".to_owned(),
        timestamp: Timestamp(1_000),
        changes,
    }
}

/// Commit initial : la fiche et la config de `pe1`.
fn initial(m: &Store) -> CommitNumber {
    let empty = DataTree::new(ctx());
    succeeded(
        m.validate_commit(commit(vec![
            DeviceChange::Record {
                device: id("pe1"),
                record: Some(b"f".to_vec()),
            },
            DeviceChange::Config {
                device: id("pe1"),
                base: None,
                difference: succeeded(diff(&empty, &tree("h0")), "différence"),
            },
        ])),
        "commit initial",
    )
}

fn annex(key: usize, bytes: &Option<Vec<u8>>) -> DeviceChange {
    DeviceChange::Annex {
        key: KEYS[key].to_owned(),
        bytes: bytes.clone(),
    }
}

fn opt_bytes() -> impl Strategy<Value = Option<Vec<u8>>> {
    prop::option::of(prop::collection::vec(any::<u8>(), 0..6))
}

fn change_annex() -> impl Strategy<Value = (usize, Option<Vec<u8>>)> {
    (0..KEYS.len(), opt_bytes())
}

fn read(m: &Store) -> BTreeMap<String, Vec<u8>> {
    let mut seen = BTreeMap::new();
    for key in succeeded(m.annex_keys(""), "clés") {
        if let Some(bytes) = succeeded(m.read_annex(&key), "lecture") {
            seen.insert(key, bytes);
        }
    }
    seen
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TECH-7
    #[test]
    fn prop_annexes_egales_au_modele(
        commits in prop::collection::vec(
            (prop::collection::vec(change_annex(), 0..4), any::<bool>(), any::<bool>()),
            1..6,
        ),
    ) {
        let m = succeeded(Store::in_memory(), "magasin");
        let mut version = initial(&m);
        let mut host = 0u32;
        let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for (changes, with_config, refused) in commits {
            let mut list: Vec<DeviceChange> =
                changes.iter().map(|(c, o)| annex(*c, o)).collect();
            if with_config {
                let old = tree(&format!("h{host}"));
                let new = tree(&format!("h{}", host + 1));
                list.push(DeviceChange::Config {
                    device: id("pe1"),
                    base: Some(version),
                    difference: succeeded(diff(&old, &new), "différence"),
                });
            }
            if refused {
                // clé vide : le commit entier est refusé, le modèle ne bouge pas
                list.push(DeviceChange::Annex { key: String::new(), bytes: Some(vec![1]) });
                prop_assert!(m.validate_commit(commit(list)).is_err());
            } else {
                let number_value = succeeded(m.validate_commit(commit(list)), "commit");
                if with_config {
                    host += 1;
                    version = number_value;
                }
                for (c, o) in &changes {
                    match o {
                        Some(bytes) => { model.insert(KEYS[*c].to_owned(), bytes.clone()); }
                        None => { model.remove(KEYS[*c]); }
                    }
                }
            }
            for key in KEYS {
                prop_assert_eq!(succeeded(m.read_annex(key), "lecture"), model.get(key).cloned());
            }
            prop_assert_eq!(read(&m), model.clone());
        }
    }

    // exigence: BRIEF-TECH-8
    #[test]
    fn prop_annexe_journal_aller_retour_octets_stables(
        index in 1u64..1000,
        list in prop::collection::vec(change_annex(), 0..5),
        avec_fiche in any::<bool>(),
    ) {
        let annexes: Vec<RecordedAnnex> = list
            .iter()
            .map(|(c, o)| RecordedAnnex { key: KEYS[*c].to_owned(), bytes: o.clone() })
            .collect();
        let changes = if avec_fiche {
            vec![nos_store::format::RecordedChange::Record {
                device: id("pe1"),
                record: Some(vec![1, 2, 3]),
            }]
        } else {
            Vec::new()
        };
        let entry = LogEntry {
            index,
            term: 0,
            commit: RecordedCommit {
                author: "alice".to_owned(),
                message: "prop".to_owned(),
                timestamp: Timestamp(7),
                changes,
            },
        };
        let schemas = ctx();
        let bytes = succeeded(encode_entry_with_annexes(&entry, &annexes), "encodage");
        let (reread_entry, annexes_relues) = succeeded(decode_entry_with_annexes(&bytes, &schemas), "décodage");
        prop_assert_eq!(&reread_entry, &entry);
        prop_assert_eq!(&annexes_relues, &annexes);
        let still = succeeded(encode_entry_with_annexes(&reread_entry, &annexes_relues), "ré-encodage");
        prop_assert_eq!(still, bytes);
    }

    // exigence: NSO-TXN-ATOMIQUE-09
    #[test]
    fn prop_commit_refuse_n_ecrit_aucune_annexe(
        prior in prop::collection::vec(change_annex(), 0..4),
        during in prop::collection::vec(change_annex(), 1..4),
        genre_echec in 0usize..3,
    ) {
        let m = succeeded(Store::in_memory(), "magasin");
        let version = initial(&m);
        let list: Vec<DeviceChange> = prior.iter().map(|(c, o)| annex(*c, o)).collect();
        succeeded(m.validate_commit(commit(list)), "annexes de départ");
        let etat_avant = read(&m);
        let dernier_avant = succeeded(m.last_commit(), "dernier");

        let empty = DataTree::new(ctx());
        let mut list: Vec<DeviceChange> = during.iter().map(|(c, o)| annex(*c, o)).collect();
        list.push(match genre_echec {
            // clé invalide
            0 => DeviceChange::Annex { key: "a\nb".to_owned(), bytes: Some(vec![9]) },
            // base obsolète
            1 => DeviceChange::Config {
                device: id("pe1"),
                base: Some(CommitNumber(version.0 + 50)),
                difference: succeeded(diff(&empty, &tree("zz")), "différence"),
            },
            // équipement inconnu
            _ => DeviceChange::Config {
                device: id("inconnu"),
                base: None,
                difference: succeeded(diff(&empty, &tree("zz")), "différence"),
            },
        });
        let outcome = m.validate_commit(commit(list));
        let refus_attendu = matches!(
            outcome,
            Err(StorageError::InvalidIdentifier { .. }
                | StorageError::BaseObsolete { .. }
                | StorageError::UnknownDevice { .. })
        );
        prop_assert!(refus_attendu);
        prop_assert_eq!(read(&m), etat_avant);
        prop_assert_eq!(succeeded(m.last_commit(), "dernier"), dernier_avant);
    }
}
