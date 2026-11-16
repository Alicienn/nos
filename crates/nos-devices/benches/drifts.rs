//! Banc de mesure Criterion « ecarts » (WP122).
//!
//! Mesures requises :
//! - `drifts_comparison_50k` : normalisation + comparaison seules, config inchangée de 50 000 lignes, en mémoire ;
//! - `drifts_simulator_50k` : détection complète contre le simulateur `nos-testkit` local, sans lenteur, même config.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use nos_connect::netconf_client::NetconfConnector;
use nos_connect::profile::DeviceProfile;
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::defaults::DefaultMode;
use nos_data::diff::diff;
use nos_data::value::DataValue;
use nos_devices::drifts::{SyncState, compare, verify_drifts};
use nos_devices::inventory::{Device, Inventory, CredentialsSource};
use nos_store::engine::{Timestamp, Store};
use nos_testkit::sim_netconf::{
    Authentication as AuthentificationSim, ConfigSimulator, ModuleYang, Simulator,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NodeXml};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

const NS: &str = "urn:nosopensource:bench:ecarts";
const MODULE: &str = "ecarts-bench";

const YANG_BENCH: &str = r#"module ecarts-bench {
  yang-version 1.1;
  namespace "urn:nosopensource:bench:ecarts";
  prefix eb;
  revision 2024-01-01;

  container ecarts {
    list item {
      key "id";
      leaf id { type uint32; }
      leaf val { type uint32; }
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
        "syntaxe YANG",
    );
    Arc::new(ok_or_panic(builder.compile(), "compilation YANG"))
}

/// Prépare un arbre de 50 000 feuilles (25 000 items x 2 feuilles : id + val).
fn prepare_tree_50k(ctx: &Arc<YangContext>) -> DataTree {
    let mut a = DataTree::new(Arc::clone(ctx));
    for i in 0..25_000u32 {
        let cur_path = ok_or_panic(
            DataPath::parse(&format!("/ecarts-bench:ecarts/item[id='{i}']/val")),
            "chemin",
        );
        ok_or_panic(
            a.define_leaf(&cur_path, DataValue::Uint32(i)),
            "définition feuille",
        );
    }
    a
}

/// Prépare l'arbre XML équivalent pour le simulateur.
fn prepare_xml_data_50k() -> NodeXml {
    let mut container = NodeXml::element(Some(NS), "ecarts");
    for i in 0..25_000u32 {
        let i_str = i.to_string();
        let item = NodeXml::element(Some(NS), "item")
            .with_child(NodeXml::element(Some(NS), "id").with_text(&i_str))
            .with_child(NodeXml::element(Some(NS), "val").with_text(&i_str));
        container = container.with_child(item);
    }
    NodeXml::element(Some(NS_NETCONF_BASE), "data").with_child(container)
}

fn two_variables() -> ((String, String), (String, String)) {
    let candidates = ["USER", "LOGNAME", "USERNAME", "HOME", "PATH", "PWD"];
    let mut found_items: Vec<(String, String)> = Vec::new();
    for name in candidates {
        if let Ok(v) = std::env::var(name)
            && !v.is_empty()
        {
            found_items.push((name.to_owned(), v));
        }
        if found_items.len() == 2 {
            break;
        }
    }
    assert!(
        found_items.len() == 2,
        "il faut deux variables d'environnement parmi {candidates:?} pour authentifier le simulateur"
    );
    let b = found_items.remove(1);
    let a = found_items.remove(0);
    (a, b)
}

fn yaml_profile(name: &str) -> String {
    format!(
        r#"name: {name}
brand: exemple
model: simulateur
family: test
support_level: simulateur
recognition:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  departure: ["{MODULE}"]
target_datastore: running
read_filters:
  - '<ecarts xmlns="{NS}"/>'
timeouts:
  connection_s: 10
  response_s: 30
defaults_mode: trim
"#
    )
}

fn drifts_comparison_50k(c: &mut Criterion) {
    let ctx = bench_ctx();
    let kept = prepare_tree_50k(&ctx);
    let read_data = kept.clone();

    // Vérification hors de la boucle mesurée
    let d = ok_or_panic(compare(&kept, &read_data, DefaultMode::Reduce), "comparer");
    assert!(d.is_empty(), "la config inchangée doit donner diff vide");

    c.bench_function("ecarts_comparaison_50k", |bencher| {
        bencher.iter(|| {
            let res = ok_or_panic(
                compare(
                    black_box(&kept),
                    black_box(&read_data),
                    black_box(DefaultMode::Reduce),
                ),
                "comparer",
            );
            black_box(res);
        });
    });

    c.bench_function("ecarts_comparaison_50k_explicite", |bencher| {
        bencher.iter(|| {
            let res = ok_or_panic(
                compare(
                    black_box(&kept),
                    black_box(&read_data),
                    black_box(DefaultMode::Explicit),
                ),
                "comparer",
            );
            black_box(res);
        });
    });
}

fn drifts_simulator_50k(c: &mut Criterion) {
    let rt = ok_or_panic(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build(),
        "runtime tokio",
    );

    let (sim, connector, eq, schema, store) = rt.block_on(async {
        let ((nom_u, val_u), (nom_p, val_p)) = two_variables();
        let mut config = ConfigSimulator::new_value(
            "sim-bench-ecarts",
            AuthentificationSim::Password {
                user: val_u,
                password: val_p,
            },
        );
        config.modules = vec![ModuleYang {
            name: MODULE.to_owned(),
            revision: "2024-01-01".to_owned(),
            namespace_names: NS.to_owned(),
            text: YANG_BENCH.to_owned(),
        }];
        config.capabilities_additional =
            vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];

        let xml_initial = prepare_xml_data_50k();
        config.config_initial = Some(Arc::new(xml_initial));

        let sim = ok_or_panic(Simulator::start(config).await, "démarrage simulateur");

        let profile_name = "bench-profil";
        let profile = ok_or_panic(
            DeviceProfile::from_yaml(&yaml_profile(profile_name)),
            "profil équipement",
        );
        let eq = ok_or_panic(
            Device::new(
                "bench-r1",
                "127.0.0.1",
                profile_name,
                CredentialsSource::Environment {
                    user: nom_u,
                    password: nom_p,
                },
                &sim.fingerprint_host_key(),
            ),
            "équipement",
        )
        .with_port(sim.address().port());

        let ctx = bench_ctx();
        let tree = prepare_tree_50k(&ctx);

        let store = ok_or_panic(Store::in_memory(), "magasin");
        ok_or_panic(
            Inventory::on(&store).add(
                eq.clone(),
                std::slice::from_ref(&profile_name.to_owned()),
                "bench",
                Timestamp(1_000_000),
            ),
            "inventaire ajouter",
        );

        let diff_initial = ok_or_panic(
            diff(&DataTree::new(Arc::clone(&ctx)), &tree),
            "diff",
        );
        let mut tx = ok_or_panic(store.writing(), "tx");
        ok_or_panic(
            tx.add(nos_store::engine::DeviceChange::Config {
                device: eq.id.clone(),
                base: None,
                difference: diff_initial,
            }),
            "ajouter config",
        );
        ok_or_panic(
            tx.validate("bench".to_owned(), "init".to_owned(), Timestamp(1_000_001)),
            "commit",
        );

        let connector = NetconfConnector::per_profile(profile);

        // Vérification à blanc que tout fonctionne
        let report = ok_or_panic(
            verify_drifts(&connector, &eq, None, &ctx, &store).await,
            "première vérification d'écarts",
        );
        assert_eq!(report.state, SyncState::InPhase);

        (sim, connector, eq, ctx, store)
    });

    c.bench_function("ecarts_simulateur_50k", |bencher| {
        bencher.iter(|| {
            let report = rt.block_on(async {
                ok_or_panic(
                    verify_drifts(
                        black_box(&connector),
                        black_box(&eq),
                        None,
                        black_box(&schema),
                        black_box(&store),
                    )
                    .await,
                    "vérification d'écarts",
                )
            });
            black_box(report);
        });
    });

    rt.block_on(async {
        sim.stop().await;
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = drifts_comparison_50k, drifts_simulator_50k
}
criterion_main!(benches);
