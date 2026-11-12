//! Banc de mesure Criterion « ecarts » (WP122).
//!
//! Mesures requises :
//! - `ecarts_comparaison_50k` : normalisation + comparaison seules, config inchangée de 50 000 lignes, en mémoire ;
//! - `ecarts_simulateur_50k` : détection complète contre le simulateur `nos-testkit` local, sans lenteur, même config.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use nos_connect::netconf_client::ConnecteurNetconf;
use nos_connect::profil::ProfilEquipement;
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::defauts::ModeDefauts;
use nos_data::diff::diff;
use nos_data::valeur::Valeur;
use nos_devices::ecarts::{EtatSynchro, comparer, verifier_ecarts};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_store::moteur::{Horodatage, Magasin};
use nos_testkit::sim_netconf::{
    Authentification as AuthentificationSim, ConfigSimulateur, ModuleYang, Simulateur,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NoeudXml};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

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

fn ok_ou_panique<T, E: std::fmt::Display>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e}"),
    }
}

fn bench_ctx() -> Arc<ContexteYang> {
    let constructeur = ok_ou_panique(
        ConstructeurContexte::nouveau().ajouter_module_texte(YANG_BENCH, FormatSource::Yang),
        "syntaxe YANG",
    );
    Arc::new(ok_ou_panique(constructeur.compiler(), "compilation YANG"))
}

/// Prépare un arbre de 50 000 feuilles (25 000 items x 2 feuilles : id + val).
fn preparer_arbre_50k(ctx: &Arc<ContexteYang>) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(Arc::clone(ctx));
    for i in 0..25_000u32 {
        let ch = ok_ou_panique(
            CheminDonnees::analyser(&format!("/ecarts-bench:ecarts/item[id='{i}']/val")),
            "chemin",
        );
        ok_ou_panique(
            a.definir_feuille(&ch, Valeur::Uint32(i)),
            "définition feuille",
        );
    }
    a
}

/// Prépare l'arbre XML équivalent pour le simulateur.
fn preparer_donnees_xml_50k() -> NoeudXml {
    let mut conteneur = NoeudXml::element(Some(NS), "ecarts");
    for i in 0..25_000u32 {
        let i_str = i.to_string();
        let item = NoeudXml::element(Some(NS), "item")
            .avec_enfant(NoeudXml::element(Some(NS), "id").avec_texte(&i_str))
            .avec_enfant(NoeudXml::element(Some(NS), "val").avec_texte(&i_str));
        conteneur = conteneur.avec_enfant(item);
    }
    NoeudXml::element(Some(NS_NETCONF_BASE), "data").avec_enfant(conteneur)
}

fn deux_variables() -> ((String, String), (String, String)) {
    let candidates = ["USER", "LOGNAME", "USERNAME", "HOME", "PATH", "PWD"];
    let mut trouvees: Vec<(String, String)> = Vec::new();
    for nom in candidates {
        if let Ok(v) = std::env::var(nom)
            && !v.is_empty()
        {
            trouvees.push((nom.to_owned(), v));
        }
        if trouvees.len() == 2 {
            break;
        }
    }
    assert!(
        trouvees.len() == 2,
        "il faut deux variables d'environnement parmi {candidates:?} pour authentifier le simulateur"
    );
    let b = trouvees.remove(1);
    let a = trouvees.remove(0);
    (a, b)
}

fn yaml_profil(nom: &str) -> String {
    format!(
        r#"nom: {nom}
marque: exemple
modele: simulateur
famille: test
niveau_support: simulateur
reconnaissance:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  depart: ["{MODULE}"]
datastore_cible: running
filtres_lecture:
  - '<ecarts xmlns="{NS}"/>'
delais:
  connexion_s: 10
  reponse_s: 30
mode_defauts: trim
"#
    )
}

fn ecarts_comparaison_50k(c: &mut Criterion) {
    let ctx = bench_ctx();
    let gardee = preparer_arbre_50k(&ctx);
    let lue = gardee.clone();

    // Vérification hors de la boucle mesurée
    let d = ok_ou_panique(comparer(&gardee, &lue, ModeDefauts::Reduire), "comparer");
    assert!(d.est_vide(), "la config inchangée doit donner diff vide");

    c.bench_function("ecarts_comparaison_50k", |bencher| {
        bencher.iter(|| {
            let res = ok_ou_panique(
                comparer(
                    black_box(&gardee),
                    black_box(&lue),
                    black_box(ModeDefauts::Reduire),
                ),
                "comparer",
            );
            black_box(res);
        });
    });

    c.bench_function("ecarts_comparaison_50k_explicite", |bencher| {
        bencher.iter(|| {
            let res = ok_ou_panique(
                comparer(
                    black_box(&gardee),
                    black_box(&lue),
                    black_box(ModeDefauts::Explicite),
                ),
                "comparer",
            );
            black_box(res);
        });
    });
}

fn ecarts_simulateur_50k(c: &mut Criterion) {
    let rt = ok_ou_panique(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build(),
        "runtime tokio",
    );

    let (sim, connecteur, eq, schema, magasin) = rt.block_on(async {
        let ((nom_u, val_u), (nom_p, val_p)) = deux_variables();
        let mut config = ConfigSimulateur::nouvelle(
            "sim-bench-ecarts",
            AuthentificationSim::MotDePasse {
                utilisateur: val_u,
                mot_de_passe: val_p,
            },
        );
        config.modules = vec![ModuleYang {
            nom: MODULE.to_owned(),
            revision: "2024-01-01".to_owned(),
            espace_noms: NS.to_owned(),
            texte: YANG_BENCH.to_owned(),
        }];
        config.capacites_supplementaires =
            vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];

        let xml_initiale = preparer_donnees_xml_50k();
        config.config_initiale = Some(Arc::new(xml_initiale));

        let sim = ok_ou_panique(Simulateur::demarrer(config).await, "démarrage simulateur");

        let nom_profil = "bench-profil";
        let profil = ok_ou_panique(
            ProfilEquipement::depuis_yaml(&yaml_profil(nom_profil)),
            "profil équipement",
        );
        let eq = ok_ou_panique(
            Equipement::nouveau(
                "bench-r1",
                "127.0.0.1",
                nom_profil,
                SourceIdentifiants::Environnement {
                    utilisateur: nom_u,
                    mot_de_passe: nom_p,
                },
                &sim.empreinte_cle_hote(),
            ),
            "équipement",
        )
        .avec_port(sim.adresse().port());

        let ctx = bench_ctx();
        let arbre = preparer_arbre_50k(&ctx);

        let magasin = ok_ou_panique(Magasin::en_memoire(), "magasin");
        ok_ou_panique(
            Inventaire::sur(&magasin).ajouter(
                eq.clone(),
                std::slice::from_ref(&nom_profil.to_owned()),
                "bench",
                Horodatage(1_000_000),
            ),
            "inventaire ajouter",
        );

        let diff_initial = ok_ou_panique(
            diff(&ArbreDonnees::nouveau(Arc::clone(&ctx)), &arbre),
            "diff",
        );
        let mut tx = ok_ou_panique(magasin.ecriture(), "tx");
        ok_ou_panique(
            tx.ajouter(nos_store::moteur::ChangementEquipement::Config {
                equipement: eq.id.clone(),
                base: None,
                difference: diff_initial,
            }),
            "ajouter config",
        );
        ok_ou_panique(
            tx.valider("bench".to_owned(), "init".to_owned(), Horodatage(1_000_001)),
            "commit",
        );

        let connecteur = ConnecteurNetconf::pour_profil(profil);

        // Vérification à blanc que tout fonctionne
        let rapport = ok_ou_panique(
            verifier_ecarts(&connecteur, &eq, None, &ctx, &magasin).await,
            "première vérification d'écarts",
        );
        assert_eq!(rapport.etat, EtatSynchro::EnPhase);

        (sim, connecteur, eq, ctx, magasin)
    });

    c.bench_function("ecarts_simulateur_50k", |bencher| {
        bencher.iter(|| {
            let rapport = rt.block_on(async {
                ok_ou_panique(
                    verifier_ecarts(
                        black_box(&connecteur),
                        black_box(&eq),
                        None,
                        black_box(&schema),
                        black_box(&magasin),
                    )
                    .await,
                    "vérification d'écarts",
                )
            });
            black_box(rapport);
        });
    });

    rt.block_on(async {
        sim.arreter().await;
    });
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = ecarts_comparaison_50k, ecarts_simulateur_50k
}
criterion_main!(benches);
