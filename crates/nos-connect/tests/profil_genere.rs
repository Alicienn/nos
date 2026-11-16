//! Tests d'acceptation verrouillés (WP834T) : génération d'une proposition de `profil.yaml`
//! à partir des capacités `<hello>` et des schémas `/netconf-state/schemas` d'un équipement.
//!
//! Aucune dépendance réseau extérieure. Les exemples d'URI sont fictifs (sauf `nokia`, profil du
//! dépôt, pour tester la déduction de la marque). Le test du simulateur ouvre une session SSH
//! locale sur `127.0.0.1` avec `nos-testkit`.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    CAP_BASE_1_1, CAP_CANDIDATE, CAP_CONFIRMED_COMMIT, CAP_MONITORING, CAP_VALIDATE,
    CAP_WRITABLE_RUNNING, Capacites, ClientNetconf, Connecteur, ConnecteurNetconf,
};
use nos_connect::netconf_transport::{
    Authentification, CibleSsh, DelaisTransport, Secret, VerificationHote,
};
use nos_connect::profil::{
    CommitConfirmeProfil, NiveauSupport, ProfilEquipement, SourceModeles, StrategieEcriture,
};
use nos_connect::profil_genere::{
    OptionsGeneration, ProfilPropose, generer_depuis_session, proposer_profil,
};
use nos_connect::schemas::SchemaDistant;
use nos_data::arbre::IdDatastore;
use nos_testkit::sim_netconf::{
    Authentification as SimAuth, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Simulateur,
};

// ---------------------------------------------------------------------------------- helpers

fn test_options(nom: &str) -> OptionsGeneration {
    OptionsGeneration {
        nom: nom.to_owned(),
        marque: None,
        modele: None,
        famille: None,
    }
}

fn build_caps(uris: &[&str]) -> Capacites {
    let list: Vec<String> = uris.iter().map(|u| (*u).to_owned()).collect();
    match Capacites::depuis_uris(&list) {
        Ok(c) => c,
        Err(e) => panic!("invalid test capabilities: {e}"),
    }
}

fn sample_schema(id: &str, ns: &str, version: Option<&str>, format: &str) -> SchemaDistant {
    SchemaDistant {
        identifiant: id.to_owned(),
        version: version.map(str::to_owned),
        format: format.to_owned(),
        espace_de_noms: ns.to_owned(),
        emplacements: vec!["NETCONF".to_owned()],
    }
}

fn default_vendor_caps() -> Capacites {
    build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_VALIDATE,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ])
}

fn default_vendor_schemas() -> Vec<SchemaDistant> {
    vec![sample_schema(
        "ex-conf",
        "urn:exemple.test:ns:conf",
        Some("2025-01-01"),
        "yang",
    )]
}

fn parse_profile(yaml: &str) -> ProfilEquipement {
    match ProfilEquipement::depuis_yaml(yaml) {
        Ok(p) => p,
        Err(e) => panic!("generated YAML rejected by depuis_yaml: {e}\n{yaml}"),
    }
}

fn expect_ok<T>(res: Result<T, ErreurConnexion>, ctx: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{ctx}: unexpected error: {e}"),
    }
}

fn expect_err(res: Result<ProfilPropose, ErreurConnexion>, ctx: &str) -> ErreurConnexion {
    match res {
        Ok(v) => panic!("{ctx}: unexpected success:\n{}", v.yaml),
        Err(e) => e,
    }
}

fn random_token() -> String {
    let mut h = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

struct SimBench {
    sim: PoigneeSimulateur,
    username: String,
    password: String,
}

impl SimBench {
    async fn start(modules: Vec<ModuleYang>, extra_caps: Vec<String>) -> SimBench {
        let username = format!("u{}", random_token());
        let password = format!("p{}{}", random_token(), random_token());
        let mut config = ConfigSimulateur::nouvelle(
            "sim-wp834-profile-gen",
            SimAuth::MotDePasse {
                utilisateur: username.clone(),
                mot_de_passe: password.clone(),
            },
        );
        config.modules = modules;
        config.capacites_supplementaires = extra_caps;
        let sim = match Simulateur::demarrer(config).await {
            Ok(s) => s,
            Err(e) => panic!("simulator start failed: {e}"),
        };
        SimBench {
            sim,
            username,
            password,
        }
    }

    async fn connect(&self) -> ClientNetconf {
        let mut target = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.username,
            Authentification::MotDePasse(Secret::nouveau(self.password.clone())),
            VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
        );
        target.port = self.sim.adresse().port();
        let connector = ConnecteurNetconf::nouveau().avec_delais(DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(10),
        });
        match connector.ouvrir(&target, None).await {
            Ok(c) => c,
            Err(e) => panic!("cannot open simulator session: {e}"),
        }
    }
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-SCHEMAS-02
#[test]
fn pgen_candidate_annoncee_donne_candidate_commit_et_datastore_candidate() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_WRITABLE_RUNNING,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();
    let prop = expect_ok(
        proposer_profil(&caps, &schemas, &test_options("exemple-cand")),
        "candidate profile",
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(profile.datastore_cible, IdDatastore::Candidate);
    assert!(profile.verrouiller);
    let strategy = match profile.strategie_ecriture_effective() {
        Ok(s) => s,
        Err(e) => panic!("invalid write strategy: {e}"),
    };
    assert_eq!(
        strategy,
        StrategieEcriture::CandidateCommit {
            commit_confirme: None,
        }
    );
}

// exigence: NSO-DEVICE-SCHEMAS-02
#[test]
fn pgen_validate_annoncee_active_valider_avant_commit() {
    let caps_with = default_vendor_caps();
    let caps_without = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();
    let with_val = parse_profile(
        &expect_ok(
            proposer_profil(&caps_with, &schemas, &test_options("with-val")),
            "with validate",
        )
        .yaml,
    );
    let without_val = parse_profile(
        &expect_ok(
            proposer_profil(&caps_without, &schemas, &test_options("without-val")),
            "without validate",
        )
        .yaml,
    );
    assert!(with_val.valider_avant_commit);
    assert!(!without_val.valider_avant_commit);
}

// exigence: NSO-DEVICE-SCHEMAS-02
#[test]
fn pgen_commit_confirme_annonce_ajoute_commit_confirme_dans_la_strategie() {
    let caps_confirmed = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_CONFIRMED_COMMIT,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let caps_plain = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();

    let confirmed = parse_profile(
        &expect_ok(
            proposer_profil(&caps_confirmed, &schemas, &test_options("conf-commit")),
            "confirmed-commit",
        )
        .yaml,
    );
    let plain = parse_profile(
        &expect_ok(
            proposer_profil(&caps_plain, &schemas, &test_options("plain-commit")),
            "plain commit",
        )
        .yaml,
    );

    let strat_confirmed = match confirmed.strategie_ecriture_effective() {
        Ok(s) => s,
        Err(e) => panic!("invalid confirmed strategy: {e}"),
    };
    let strat_plain = match plain.strategie_ecriture_effective() {
        Ok(s) => s,
        Err(e) => panic!("invalid plain strategy: {e}"),
    };
    assert_eq!(
        strat_confirmed,
        StrategieEcriture::CandidateCommit {
            commit_confirme: Some(CommitConfirmeProfil {
                delai: Duration::from_secs(120),
                persist: false,
            }),
        }
    );
    assert_eq!(
        strat_plain,
        StrategieEcriture::CandidateCommit {
            commit_confirme: None,
        }
    );
}

// exigence: NSO-DEVICE-SCHEMAS-02
#[test]
fn pgen_seulement_running_inscriptible_donne_running_direct() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_WRITABLE_RUNNING,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();
    let prop = expect_ok(
        proposer_profil(&caps, &schemas, &test_options("running-only")),
        "writable-running",
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(profile.datastore_cible, IdDatastore::Running);
    assert!(profile.verrouiller);
    let strategy = match profile.strategie_ecriture_effective() {
        Ok(s) => s,
        Err(e) => panic!("invalid strategy: {e}"),
    };
    assert_eq!(strategy, StrategieEcriture::RunningDirect);
}

// exigence: NSO-DEVICE-SCHEMAS-02
#[test]
fn pgen_ni_candidate_ni_running_inscriptible_est_refuse() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_MONITORING,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();
    let err = expect_err(
        proposer_profil(&caps, &schemas, &test_options("read-only")),
        "no writable datastore",
    );
    assert!(
        matches!(err, ErreurConnexion::CapaciteAbsente { .. }),
        "expected CapaciteAbsente, got: {err}"
    );
}

// exigence: NSO-DEVICE-SCHEMAS-03
#[test]
fn pgen_reconnaissance_vient_des_capacites_du_constructeur() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2018-02-20",
        "urn:exemple.test:cap:proprietary",
        "urn:exemple.test:ns:zeta?module=ex-zeta&revision=2025-01-01",
        "urn:exemple.test:ns:alpha?module=ex-alpha&revision=2025-01-01",
        "urn:exemple.test:ns:alpha?module=ex-alpha-bis&revision=2025-01-01",
        "urn:exemple.test:ns:beta?module=ex-beta&revision=2025-01-01",
        "urn:exemple.test:ns:gamma?module=ex-gamma&revision=2025-01-01",
    ]);
    let schemas = vec![
        sample_schema(
            "ex-alpha",
            "urn:exemple.test:ns:alpha",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-beta",
            "urn:exemple.test:ns:beta",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-gamma",
            "urn:exemple.test:ns:gamma",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-zeta",
            "urn:exemple.test:ns:zeta",
            Some("2025-01-01"),
            "yang",
        ),
    ];
    let prop = expect_ok(
        proposer_profil(&caps, &schemas, &test_options("vendor-rec")),
        "recognition patterns",
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(
        profile.reconnaissance,
        vec![
            "urn:exemple.test:ns:alpha*".to_owned(),
            "urn:exemple.test:ns:beta*".to_owned(),
            "urn:exemple.test:ns:gamma*".to_owned(),
        ]
    );
    assert!(profile.reconnait(&caps));
}

// exigence: NSO-DEVICE-SCHEMAS-03
#[test]
fn pgen_aucune_capacite_du_constructeur_est_refusee() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2018-02-20",
        "urn:exemple.test:cap:no-module",
    ]);
    let schemas = vec![sample_schema(
        "ietf-interfaces",
        "urn:ietf:params:xml:ns:yang:ietf-interfaces",
        Some("2018-02-20"),
        "yang",
    )];
    let err = expect_err(
        proposer_profil(&caps, &schemas, &test_options("no-vendor")),
        "no vendor module capability",
    );
    assert!(
        matches!(err, ErreurConnexion::ProfilInvalide { .. }),
        "expected ProfilInvalide, got: {err}"
    );
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn pgen_modules_de_depart_sont_les_modules_du_constructeur() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:ietf:params:xml:ns:yang:ietf-interfaces?module=ietf-interfaces&revision=2018-02-20",
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
        "urn:exemple.test:ns:bgp?module=ex-bgp&revision=2025-01-01",
    ]);
    let schemas = vec![
        sample_schema(
            "ietf-interfaces",
            "urn:ietf:params:xml:ns:yang:ietf-interfaces",
            Some("2018-02-20"),
            "yang",
        ),
        sample_schema(
            "ex-conf",
            "urn:exemple.test:ns:conf",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-conf",
            "urn:exemple.test:ns:conf",
            Some("2024-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-bgp",
            "urn:exemple.test:ns:bgp",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-yin-only",
            "urn:exemple.test:ns:conf",
            Some("2025-01-01"),
            "yin",
        ),
        sample_schema(
            "ex-other",
            "urn:autre.test:ns:other",
            Some("2025-01-01"),
            "yang",
        ),
    ];
    let prop = expect_ok(
        proposer_profil(&caps, &schemas, &test_options("depart-modules")),
        "depart modules",
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(profile.modules.source, SourceModeles::GetSchema);
    assert_eq!(
        profile.modules.depart,
        vec!["ex-bgp".to_owned(), "ex-conf".to_owned()]
    );
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn pgen_sans_monitoring_le_get_schema_est_impossible() {
    let caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        "urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let schemas = default_vendor_schemas();
    let err = expect_err(
        proposer_profil(&caps, &schemas, &test_options("no-monitoring")),
        "missing monitoring",
    );
    assert!(
        matches!(err, ErreurConnexion::CapaciteAbsente { .. }),
        "expected CapaciteAbsente, got: {err}"
    );
}

// exigence: NSO-DEVICE-SCHEMAS-01
#[test]
fn pgen_le_yaml_produit_est_relu_par_depuis_yaml() {
    let caps = default_vendor_caps();
    let schemas = default_vendor_schemas();
    let mut opts = test_options("exemple-relu");
    opts.marque = Some("exemple".to_owned());
    opts.modele = Some("routeur-x".to_owned());
    opts.famille = Some("x-series".to_owned());
    let prop = expect_ok(proposer_profil(&caps, &schemas, &opts), "round-trip YAML");
    assert!(
        prop.yaml.starts_with('#'),
        "generated YAML must start with a header comment:\n{}",
        prop.yaml
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(profile.nom, "exemple-relu");
    assert_eq!(profile.niveau_support, NiveauSupport::Communautaire);
    assert_eq!(profile.datastore_cible, IdDatastore::Candidate);
    assert_eq!(
        profile.reconnaissance,
        vec!["urn:exemple.test:ns:conf*".to_owned()]
    );
    assert_eq!(profile.modules.source, SourceModeles::GetSchema);
    assert_eq!(profile.modules.depart, vec!["ex-conf".to_owned()]);
    assert!(!profile.filtres_lecture.is_empty());
    let strategy = match profile.strategie_ecriture_effective() {
        Ok(s) => s,
        Err(e) => panic!("invalid strategy: {e}"),
    };
    assert_eq!(
        strategy,
        StrategieEcriture::CandidateCommit {
            commit_confirme: None,
        }
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn pgen_marque_deduite_ou_donnee_et_avertissements() {
    let nokia_caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-01-01",
    ]);
    let nokia_schemas = vec![sample_schema(
        "nokia-conf",
        "urn:nokia.com:sros:ns:yang:sr:conf",
        Some("2025-01-01"),
        "yang",
    )];
    let deduced = expect_ok(
        proposer_profil(&nokia_caps, &nokia_schemas, &test_options("nokia-auto")),
        "deduced brand",
    );
    let deduced_profile = parse_profile(&deduced.yaml);
    assert_eq!(deduced_profile.marque, "nokia");
    assert_eq!(deduced_profile.modele, "a-completer");
    assert_eq!(deduced_profile.famille, "a-completer");
    assert!(
        deduced
            .avertissements
            .iter()
            .any(|w| w.to_lowercase().contains("filtre"))
            && deduced
                .avertissements
                .iter()
                .any(|w| w.to_lowercase().contains("compl"))
            && deduced.avertissements.len() >= 3,
        "expected warnings for model, family, and filters: {:?}",
        deduced.avertissements
    );

    let forced_opts = OptionsGeneration {
        nom: "nokia-override".to_owned(),
        marque: Some("exemple-marque".to_owned()),
        modele: Some("modele-1".to_owned()),
        famille: Some("famille-1".to_owned()),
    };
    let forced = expect_ok(
        proposer_profil(&nokia_caps, &nokia_schemas, &forced_opts),
        "forced brand",
    );
    let forced_profile = parse_profile(&forced.yaml);
    assert_eq!(forced_profile.marque, "exemple-marque");
    assert_eq!(forced_profile.modele, "modele-1");
    assert_eq!(forced_profile.famille, "famille-1");
    assert!(
        forced
            .avertissements
            .iter()
            .any(|w| w.to_lowercase().contains("filtre")),
        "expected filter warning even when metadata is provided: {:?}",
        forced.avertissements
    );

    let opaque_caps = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_MONITORING,
        "urn:opaque:conf?module=ex-conf&revision=2025-01-01",
    ]);
    let opaque_schemas = vec![sample_schema(
        "ex-conf",
        "urn:opaque:conf",
        Some("2025-01-01"),
        "yang",
    )];
    let unknown = expect_ok(
        proposer_profil(&opaque_caps, &opaque_schemas, &test_options("opaque-brand")),
        "undeducible brand",
    );
    let unknown_profile = parse_profile(&unknown.yaml);
    assert_eq!(unknown_profile.marque, "inconnue");
    assert!(
        unknown
            .avertissements
            .iter()
            .any(|w| w.to_lowercase().contains("marque")),
        "expected warning when brand cannot be deduced: {:?}",
        unknown.avertissements
    );
}

// exigence: BRIEF-SEC-5
#[test]
fn pgen_nom_de_profil_invalide_est_refuse() {
    let caps = default_vendor_caps();
    let schemas = default_vendor_schemas();
    let too_long = "a".repeat(64);
    for invalid in ["../x", "A", "", too_long.as_str()] {
        let err = expect_err(
            proposer_profil(&caps, &schemas, &test_options(invalid)),
            &format!("invalid profile name {invalid:?}"),
        );
        assert!(
            matches!(err, ErreurConnexion::ProfilInvalide { .. }),
            "expected ProfilInvalide for {invalid:?}, got: {err}"
        );
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn pgen_deux_generations_donnent_le_meme_yaml() {
    let caps_a = build_caps(&[
        CAP_BASE_1_1,
        CAP_CANDIDATE,
        CAP_VALIDATE,
        CAP_MONITORING,
        "urn:exemple.test:ns:beta?module=ex-beta&revision=2025-01-01",
        "urn:exemple.test:ns:alpha?module=ex-alpha&revision=2025-01-01",
    ]);
    let caps_b = build_caps(&[
        CAP_MONITORING,
        "urn:exemple.test:ns:alpha?module=ex-alpha&revision=2025-01-01",
        CAP_VALIDATE,
        "urn:exemple.test:ns:beta?module=ex-beta&revision=2025-01-01",
        CAP_CANDIDATE,
        CAP_BASE_1_1,
    ]);
    let schemas_a = vec![
        sample_schema(
            "ex-beta",
            "urn:exemple.test:ns:beta",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-alpha",
            "urn:exemple.test:ns:alpha",
            Some("2025-01-01"),
            "yang",
        ),
    ];
    let schemas_b = vec![
        sample_schema(
            "ex-alpha",
            "urn:exemple.test:ns:alpha",
            Some("2025-01-01"),
            "yang",
        ),
        sample_schema(
            "ex-beta",
            "urn:exemple.test:ns:beta",
            Some("2025-01-01"),
            "yang",
        ),
    ];
    let first = expect_ok(
        proposer_profil(&caps_a, &schemas_a, &test_options("det-prof")),
        "first generation",
    );
    let second = expect_ok(
        proposer_profil(&caps_b, &schemas_b, &test_options("det-prof")),
        "second generation",
    );
    assert_eq!(first.yaml, second.yaml);
    assert_eq!(first.avertissements, second.avertissements);
}

// exigence: NSO-DEVICE-CONNECT-10
#[tokio::test]
async fn pgen_generer_depuis_la_session_du_simulateur() {
    let module = ModuleYang {
        nom: "ex-conf".to_owned(),
        revision: "2025-01-01".to_owned(),
        espace_noms: "urn:exemple.test:ns:conf".to_owned(),
        texte: concat!(
            "module ex-conf {\n",
            "  yang-version 1.1;\n",
            "  namespace \"urn:exemple.test:ns:conf\";\n",
            "  prefix exc;\n",
            "  revision 2025-01-01;\n",
            "}\n",
        )
        .to_owned(),
    };
    let bench = SimBench::start(
        vec![module],
        vec!["urn:exemple.test:ns:conf?module=ex-conf&revision=2025-01-01".to_owned()],
    )
    .await;
    let mut session = bench.connect().await;
    let prop = expect_ok(
        generer_depuis_session(&mut session, &test_options("sim-exemple")).await,
        "generate from simulator session",
    );
    let profile = parse_profile(&prop.yaml);
    assert_eq!(profile.nom, "sim-exemple");
    assert_eq!(profile.marque, "exemple");
    assert_eq!(profile.modules.depart, vec!["ex-conf".to_owned()]);
    assert!(!prop.yaml.contains("127.0.0.1"));
    assert!(!prop.yaml.contains(&bench.username));
    assert!(!prop.yaml.contains(&bench.password));
}
