//! Propriétés (WP213T) : retour en arrière de `nos-store` (contrat WP202, § 4.6, invariants R2 à R11).
//!
//! Le module YANG `example-rt` est inventé pour ces tests. Une suite de 2 à 8 versions est engendrée sur
//! 1 à 3 équipements ; un petit modèle en mémoire (interface -> feuille -> valeur) sert d'oracle.
//! Le magasin n'écrit pas le retour : l'étape finale est simulée avec `validate_commit`.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::{Difference, apply, diff};
use nos_store::errors::StorageError;
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_store::returned::{ReturnScope, PrepareReturn, return_message};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const EXAMPLE_RT: &str = r#"
module ex-rt {
  yang-version 1.1; namespace "urn:nos:test:rt"; prefix rt;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type string; }
    }
  }
}
"#;

const ROOT: &str = "/ex-rt:conf";
const DEVICES: [&str; 3] = ["r1", "r2", "r3"];
const INTERFACES: [&str; 4] = ["eth0", "eth1", "eth2", "eth3"];
const LEAVES: [&str; 2] = ["description", "mtu"];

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
            ContextBuilder::new().add_module_text(EXAMPLE_RT, FormatSource::Yang),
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

/// Modèle d'une config : interface -> (feuille -> valeur).
type Model = BTreeMap<String, BTreeMap<String, String>>;

fn tree_of(m: &Model) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (name, leaves) in m {
        for (leaf, value) in leaves {
            let path = cur_path(&format!("{ROOT}/interface[name='{name}']/{leaf}"));
            succeeded(a.define_text(&path, value), "définir une feuille");
        }
    }
    a
}

fn applied(tree: &DataTree, d: &Difference) -> DataTree {
    let mut copy = tree.clone();
    succeeded(apply(&mut copy, d), "application de la différence");
    copy
}

/// Un modèle non vide : 1 à 3 interfaces, chacune avec 1 ou 2 feuilles.
fn strategy_model() -> impl Strategy<Value = Model> {
    prop::collection::btree_map(
        prop::sample::select(INTERFACES.to_vec()).prop_map(str::to_owned),
        prop::collection::btree_map(
            prop::sample::select(LEAVES.to_vec()).prop_map(str::to_owned),
            prop::sample::select(vec!["v0", "v1", "v2", "v3"]).prop_map(str::to_owned),
            1..=2,
        ),
        1..=3,
    )
}

/// 2 à 8 versions ; chaque version donne, pour les 3 équipements, un modèle ou rien.
fn strategy_sequence() -> impl Strategy<Value = Vec<Vec<Option<Model>>>> {
    prop::collection::vec(
        prop::collection::vec(prop::option::of(strategy_model()), 3),
        2..=8,
    )
}

fn proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 128,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Magasin et oracle.
struct Scenario {
    store: Store,
    last: u64,
    versions: BTreeMap<String, u64>,
    models: BTreeMap<String, Model>,
    /// Par commit (indice = numéro - 1) : ce qui a été écrit.
    writes_done: Vec<Vec<(String, Model)>>,
}

impl Scenario {
    fn new() -> Scenario {
        Scenario {
            store: succeeded(Store::in_memory(), "magasin en mémoire"),
            last: 0,
            versions: BTreeMap::new(),
            models: BTreeMap::new(),
            writes_done: Vec::new(),
        }
    }

    fn validate(&mut self, message: &str, changes: Vec<DeviceChange>) {
        let number_value = succeeded(
            self.store.validate_commit(NewCommit {
                author: "test".to_owned(),
                message: message.to_owned(),
                timestamp: Timestamp(1_700_000_000_000 + self.last + 1),
                changes,
            }),
            "valider_commit",
        );
        self.last = number_value.0;
    }

    /// Un commit qui écrit la config de chaque équipement donné.
    fn write(&mut self, ops: &[(String, Model)]) {
        let mut changes = Vec::new();
        let number_value = self.last + 1;
        for (e, m) in ops {
            if !self.models.contains_key(e) {
                changes.push(DeviceChange::Record {
                    device: id(e),
                    record: Some(format!("fiche {e}").into_bytes()),
                });
            }
            let empty = Model::new();
            let prior = tree_of(self.models.get(e).unwrap_or(&empty));
            changes.push(DeviceChange::Config {
                device: id(e),
                base: self.versions.get(e).copied().map(CommitNumber),
                difference: succeeded(diff(&prior, &tree_of(m)), "différence"),
            });
            self.versions.insert(e.clone(), number_value);
            self.models.insert(e.clone(), m.clone());
        }
        self.validate("commit de test", changes);
        self.writes_done.push(ops.to_vec());
    }

    /// Construit la suite : les versions sans changement sont sautées. La première version écrit
    /// toujours `r1`.
    fn from_sequence(sequence: &[Vec<Option<Model>>]) -> Scenario {
        let mut s = Scenario::new();
        for (i, version) in sequence.iter().enumerate() {
            let mut ops = Vec::new();
            for (j, name) in DEVICES.iter().enumerate() {
                let wanted = match (&version[j], i, j) {
                    (Some(m), _, _) => Some(m.clone()),
                    (None, 0, 0) => {
                        let mut m = Model::new();
                        m.entry("eth0".to_owned())
                            .or_default()
                            .insert("description".to_owned(), "init".to_owned());
                        Some(m)
                    }
                    (None, _, _) => None,
                };
                if let Some(m) = wanted.filter(|m| s.models.get(*name) != Some(m)) {
                    ops.push(((*name).to_owned(), m));
                }
            }
            if !ops.is_empty() {
                s.write(&ops);
            }
        }
        s
    }

    /// Écrit des différences telles quelles (étape finale d'un retour).
    fn write_differences(
        &mut self,
        message: &str,
        ops: Vec<(DeviceId, CommitNumber, Difference)>,
    ) {
        let number_value = self.last + 1;
        let mut changes = Vec::new();
        for (device, base, difference) in ops {
            self.versions.insert(device.to_string(), number_value);
            changes.push(DeviceChange::Config {
                device,
                base: Some(base),
                difference,
            });
        }
        self.validate(message, changes);
    }

    /// Modèle de `e` à la version `k` (dernière écriture à ou avant `k`).
    fn model_a(&self, e: &str, k: u64) -> Option<&Model> {
        let mut current = None;
        for notes in self.writes_done.iter().take(k as usize) {
            for (name, m) in notes {
                if name == e {
                    current = Some(m);
                }
            }
        }
        current
    }

    fn has_version(&self, e: &str, k: u64) -> DataTree {
        match succeeded(
            self.store.read_version(&id(e), n(k), &ctx()),
            "read_version",
        ) {
            Some(a) => a,
            None => panic!("{e} n'a pas de config à la version {k}"),
        }
    }

    fn prepare(&self, target: u64, scope: &ReturnScope) -> PrepareReturn {
        succeeded(
            self.store.prepare_return(n(target), scope, &ctx()),
            "preparer_retour",
        )
    }

    /// Équipements qui ont une config à la version `k`.
    fn present_at(&self, k: u64) -> Vec<&'static str> {
        DEVICES
            .iter()
            .copied()
            .filter(|e| self.model_a(e, k).is_some())
            .collect()
    }

    /// Applique un retour préparé (seulement les différences non vides).
    fn apply_return(&mut self, p: &PrepareReturn, target: u64) {
        let ops: Vec<_> = p
            .devices
            .iter()
            .filter(|r| !r.difference.is_empty())
            .map(|r| {
                (
                    r.device.clone(),
                    r.current_version,
                    r.difference.clone(),
                )
            })
            .collect();
        if !ops.is_empty() {
            self.write_differences(&return_message(n(target)), ops);
        }
    }
}

fn device_names(p: &PrepareReturn) -> Vec<String> {
    p.devices
        .iter()
        .map(|r| r.device.to_string())
        .collect()
}

proptest! {
    #![proptest_config(proptest_config())]

    #[test]
    fn prop_retour_ramene_exactement_a_la_cible(
        sequence in strategy_sequence(),
        choice in any::<prop::sample::Index>(),
    ) {
        // exigence: NSO-TXN-ROLLBACK-05
        let s = Scenario::from_sequence(&sequence);
        let nc = s.last;
        let k = choice.index(nc as usize) as u64 + 1;
        let p = s.prepare(k, &ReturnScope::All);
        let expected_all: Vec<String> = s.present_at(k).iter().map(|e| (*e).to_owned()).collect();
        prop_assert_eq!(device_names(&p), expected_all);
        // Un équipement sans config à la cible, mais avec une config aujourd'hui, est ignoré.
        let ignores_attendus: Vec<String> = s
            .present_at(nc)
            .into_iter()
            .filter(|e| s.model_a(e, k).is_none())
            .map(str::to_owned)
            .collect();
        let ignored_fields: Vec<String> = p.ignored_fields.iter().map(|i| i.device.to_string()).collect();
        prop_assert_eq!(ignored_fields, ignores_attendus);
        for r in &p.devices {
            let e = r.device.to_string();
            let desired = s.has_version(&e, k);
            prop_assert_eq!(&desired, &tree_of(s.model_a(&e, k).unwrap_or(&Model::new())));
            prop_assert_eq!(&r.target, &desired);
            prop_assert_eq!(applied(&s.has_version(&e, nc), &r.difference), desired.clone());
            // Différence entre l'arbre obtenu et la cible : vide.
            let remains = succeeded(diff(&applied(&s.has_version(&e, nc), &r.difference), &desired), "différence");
            prop_assert!(remains.is_empty());
        }
    }

    #[test]
    fn prop_retour_vers_l_actuelle_vide(sequence in strategy_sequence()) {
        // exigence: NSO-CLI-CONFIG-09
        let s = Scenario::from_sequence(&sequence);
        let p = s.prepare(s.last, &ReturnScope::All);
        prop_assert_eq!(device_names(&p), s.present_at(s.last));
        prop_assert!(p.ignored_fields.is_empty());
        prop_assert!(p.devices.iter().all(|r| r.difference.is_empty()));
        prop_assert!(p.is_empty());
    }

    #[test]
    fn prop_retour_idempotent(
        sequence in strategy_sequence(),
        choice in any::<prop::sample::Index>(),
    ) {
        // exigence: NSO-TXN-ROLLBACK-05
        let mut s = Scenario::from_sequence(&sequence);
        let k = choice.index(s.last as usize) as u64 + 1;
        let p = s.prepare(k, &ReturnScope::All);
        s.apply_return(&p, k);
        let after = s.prepare(k, &ReturnScope::All);
        prop_assert!(after.is_empty());
        for r in &after.devices {
            let e = r.device.to_string();
            prop_assert_eq!(s.has_version(&e, s.last), s.has_version(&e, k));
        }
    }

    #[test]
    fn prop_retour_partiel_ne_touche_pas_les_autres(
        sequence in strategy_sequence(),
        choice in any::<prop::sample::Index>(),
        masked in prop::collection::vec(any::<bool>(), 3),
    ) {
        // exigence: NSO-CLI-CONFIG-11
        let mut s = Scenario::from_sequence(&sequence);
        let prior = s.last;
        let k = choice.index(prior as usize) as u64 + 1;
        let chosen_items: Vec<&str> = DEVICES
            .iter()
            .copied()
            .enumerate()
            .filter(|(j, e)| masked[*j] && s.model_a(e, k).is_some())
            .map(|(_, e)| e)
            .collect();
        let scope = ReturnScope::Devices(chosen_items.iter().map(|e| id(e)).collect());
        let p = s.prepare(k, &scope);
        prop_assert_eq!(device_names(&p), chosen_items.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>());
        s.apply_return(&p, k);
        for e in s.present_at(prior) {
            let now = s.has_version(e, s.last);
            if chosen_items.contains(&e) {
                prop_assert_eq!(now, s.has_version(e, k));
            } else {
                prop_assert_eq!(now, s.has_version(e, prior));
            }
        }
    }

    #[test]
    fn prop_fraicheur_refuse_ssi_branche_touchee_changee(
        sequence in strategy_sequence(),
        choice in any::<prop::sample::Index>(),
        who in any::<prop::sample::Index>(),
        interface in prop::sample::select(INTERFACES.to_vec()),
        leaf in prop::sample::select(LEAVES.to_vec()),
    ) {
        // exigence: NSO-TXN-CONCURRENCE-04
        let mut s = Scenario::from_sequence(&sequence);
        let k = choice.index(s.last as usize) as u64 + 1;
        let p = s.prepare(k, &ReturnScope::All);
        // Une écriture quelconque entre la préparation et la vérification : une feuille d'un
        // équipement qui a une config.
        let existing_nodes = s.present_at(s.last);
        let w = existing_nodes[who.index(existing_nodes.len())];
        let mut new = s.models.get(w).cloned().unwrap_or_default();
        new
            .entry(interface.to_owned())
            .or_default()
            .insert(leaf.to_owned(), "ecrit".to_owned());
        prop_assume!(s.models.get(w) != Some(&new));
        s.write(&[(w.to_owned(), new)]);
        let chemin_ecrit = cur_path(&format!("{ROOT}/interface[name='{interface}']/{leaf}"));
        // Refus attendu si et seulement si la branche d'un chemin touché contient la feuille écrite.
        let refus_attendu = p
            .devices
            .iter()
            .filter(|r| r.device == id(w))
            .any(|r| {
                r.difference
                    .touched_paths()
                    .iter()
                    .any(|c| c.is_prefix_of(&chemin_ecrit))
            });
        let outcome = p.verify_freshness(&s.store, &ctx());
        if refus_attendu {
            match outcome {
                Err(StorageError::VersionConflict { device, branches, .. }) => {
                    prop_assert_eq!(device, id(w));
                    prop_assert!(!branches.is_empty());
                }
                other => prop_assert!(false, "conflit attendu : {:?}", other),
            }
        } else {
            let targets = match outcome {
                Ok(c) => c,
                Err(e) => return Err(TestCaseError::fail(format!("accepté attendu : {e:?}"))),
            };
            prop_assert_eq!(targets.len(), p.devices.len());
            for (c, r) in targets.iter().zip(&p.devices) {
                let e = r.device.to_string();
                let found_entry = s.has_version(&e, s.last);
                prop_assert_eq!(&c.device, &r.device);
                prop_assert_eq!(c.base, n(s.versions.get(&e).copied().unwrap_or(0)));
                // R11 : la cible est la config trouvée plus la différence du retour.
                prop_assert_eq!(&c.target, &applied(&found_entry, &r.difference));
                if c.base == r.current_version {
                    prop_assert_eq!(&c.target, &r.target);
                }
                let d = succeeded(diff(&found_entry, &c.target), "différence");
                prop_assert_eq!(d.touched_paths(), r.difference.touched_paths());
            }
        }
    }
}
