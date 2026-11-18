//! Locked acceptance tests of WP019: measurement skeleton (`bench`), brief objectives,
//! 5 % regression detection and binary `nos-bench`.
//!
//! These tests rely only on the public signatures of the contract
//! (`contrats/nos-testkit/testkit.md`, §10, §11 and §13). They fail until WP019 is written.
//! The input files are written by the tests into a temporary folder; only
//! `bench/objectives.yaml` and `bench/scenarios/small.yaml` are read from the repository.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nos_testkit::bench::{
    BenchError, Measure, MeasureDefinition, MeasureDirection, MeasureResults, MeasureScenario,
    Objective, ObjectiveState, Profile, detect_regressions, execute_measures, load_objectives,
    objectives_state, relative_drift,
};
use proptest::prelude::*;

type Res = Result<(), Box<dyn Error>>;

const PP: MeasureDirection = MeasureDirection::SmallerIsBetter;
const PG: MeasureDirection = MeasureDirection::LargerIsBetter;

// ------------------------------------------------------------------ aides

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn folder_temp(name: &str) -> Result<PathBuf, std::io::Error> {
    let folder =
        std::env::temp_dir().join(format!("nos-testkit-bench-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder)?;
    Ok(folder)
}

fn path_text(path: &Path) -> Result<String, Box<dyn Error>> {
    Ok(path.to_str().ok_or("chemin non UTF-8")?.to_string())
}

fn measure(id: &str, direction: MeasureDirection, samples: &[f64]) -> Measure {
    Measure {
        id: id.to_string(),
        unit: "ms".to_string(),
        direction,
        samples: samples.to_vec(),
    }
}

fn results(profile: Profile, machine: &str, measures: Vec<Measure>) -> MeasureResults {
    MeasureResults {
        profile,
        machine: machine.to_string(),
        commit: "commit-test".to_string(),
        measures,
    }
}

/// "Small" results of machine `m` with a single `m1` measurement (one sample).
fn single(direction: MeasureDirection, value: f64) -> MeasureResults {
    results(
        Profile::Small,
        "m",
        vec![measure("m1", direction, &[value])],
    )
}

fn objective(id: &str, measure: &str, threshold: f64, direction: MeasureDirection) -> Objective {
    Objective {
        id: id.to_string(),
        description: format!("objectif {id}"),
        measure: measure.to_string(),
        threshold,
        unit: "s".to_string(),
        direction,
        milestone: "J8".to_string(),
    }
}

fn file_objectives_delivered() -> PathBuf {
    root_repository().join("bench").join("objectifs.yaml")
}

/// The 13 rows of the FIXED table: (id, measurement, threshold, unit, direction).
fn fixed_array() -> Vec<(
    &'static str,
    &'static str,
    f64,
    &'static str,
    MeasureDirection,
)> {
    vec![
        ("BRIEF-PERF-1", "ecarts_10000_inchanges", 120.0, "s", PP),
        ("BRIEF-PERF-2", "synchro_1000x50000_lignes", 600.0, "s", PP),
        ("BRIEF-PERF-2", "synchro_surcout_outil", 10.0, "%", PP),
        ("BRIEF-PERF-3", "transaction_petite_surcout", 50.0, "ms", PP),
        ("BRIEF-PERF-4", "service_deploiement_500", 180.0, "s", PP),
        ("BRIEF-PERF-5", "service_modif_parametre_500", 30.0, "s", PP),
        (
            "BRIEF-PERF-5",
            "service_modif_equipements_non_concernes_touches",
            0.0,
            "nombre",
            PP,
        ),
        ("BRIEF-PERF-6", "demarrage_10000", 30.0, "s", PP),
        ("BRIEF-PERF-7", "maj_structure_coupures", 0.0, "nombre", PP),
        (
            "BRIEF-PERF-8",
            "memoire_depassement_plafond",
            0.0,
            "octets",
            PP,
        ),
        ("BRIEF-PERF-9", "nso_ratio_ecarts", 5.0, "ratio", PG),
        ("BRIEF-PERF-9", "nso_ratio_modif_service", 5.0, "ratio", PG),
        ("BRIEF-PERF-9", "nso_ratio_minimum_autres", 1.0, "ratio", PG),
    ]
}

const SCENARIO_REDUCED: &str = "\
mesures:
  - id: m_demarrage
    type: demarrage_flotte
    parametres:
      nombre: 10
      lignes: 50
    repetitions: 3
  - id: m_get
    type: traitement_get_config
    parametres:
      lignes: 100
    repetitions: 3
";

fn write_text(path: &Path, text: &str) -> Result<(), std::io::Error> {
    std::fs::write(path, text)
}

/// Writes by hand a results file (three identical samples
/// per measurement), so as not to depend on `MeasureResults::write`.
fn write_reference(
    path: &Path,
    profile: &str,
    machine: &str,
    measures: &[(&str, f64)],
) -> Result<(), std::io::Error> {
    let mut text = format!("profile: {profile}\nmachine: {machine}\ncommit: reference\nmesures:\n");
    for (id, value) in measures {
        text.push_str(&format!(
            "  - id: {id}\n    unite: ms\n    direction: plus_petit_meilleur\n    echantillons: [{v:.12}, {v:.12}, {v:.12}]\n",
            v = value
        ));
    }
    std::fs::write(path, text)
}

struct Output {
    code: i32,
    text: String,
}

/// Runs `nos-bench` in `cwd`. `NOS_BENCH_MACHINE` is removed from the environment unless `env_machine` sets it.
fn launch(
    args: &[String],
    cwd: &Path,
    env_machine: Option<&str>,
) -> Result<Output, Box<dyn Error>> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nos-bench"));
    command
        .args(args)
        .current_dir(cwd)
        .env_remove("NOS_BENCH_MACHINE");
    if let Some(machine) = env_machine {
        command.env("NOS_BENCH_MACHINE", machine);
    }
    let output = command.output()?;
    let code = output
        .status
        .code()
        .ok_or("nos-bench terminé par un signal")?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(Output { code, text })
}

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

// ------------------------------------------------------------------ objectives

#[test]
fn brief_objectives() -> Res {
    // exigence: BRIEF-PERF-1, BRIEF-PERF-2, BRIEF-PERF-3, BRIEF-PERF-4, BRIEF-PERF-5, BRIEF-PERF-6, BRIEF-PERF-7, BRIEF-PERF-8, BRIEF-PERF-9
    let objectives = load_objectives(&file_objectives_delivered())?;
    let expected = fixed_array();
    assert_eq!(objectives.len(), 13);
    for (id, nom_mesure, threshold, unit, direction) in &expected {
        let found_all: Vec<&Objective> = objectives
            .iter()
            .filter(|o| o.measure == *nom_mesure)
            .collect();
        assert_eq!(
            found_all.len(),
            1,
            "mesure {nom_mesure} : une seule ligne attendue"
        );
        let o = found_all[0];
        assert_eq!(o.id, *id, "id de {nom_mesure}");
        assert_eq!(o.threshold, *threshold, "seuil de {nom_mesure}");
        assert_eq!(o.unit, *unit, "unité de {nom_mesure}");
        assert_eq!(o.direction, *direction, "sens de {nom_mesure}");
        assert_eq!(o.milestone, "J8", "jalon de {nom_mesure}");
    }
    // Each BRIEF-PERF-1 to 9 appears at least once.
    for n in 1..=9 {
        let id = format!("BRIEF-PERF-{n}");
        assert!(objectives.iter().any(|o| o.id == id), "{id} absent");
    }
    Ok(())
}

#[test]
fn valid_objectives_temp_folder() -> Res {
    // exigence: BRIEF-PERF-10
    let folder = folder_temp("objectifs_valides")?;
    let file = folder.join("objectifs.yaml");
    write_text(
        &file,
    )?;
    let objectives = load_objectives(&file)?;
    assert_eq!(
        objectives,
        vec![
            Objective {
                id: "BRIEF-PERF-1".into(),
                description: "Vérification des écarts".into(),
                measure: "m_ecarts".into(),
                threshold: 120.0,
                unit: "s".into(),
                direction: PP,
                milestone: "J8".into(),
            },
            Objective {
                id: "BRIEF-PERF-9".into(),
                measure: "m_ratio".into(),
                threshold: 2.5,
                unit: "ratio".into(),
                direction: PG,
                milestone: "J8".into(),
            },
        ]
    );
    Ok(())
}

#[test]
fn invalid_objectives() -> Res {
    // exigence: BRIEF-PERF-10
    let folder = folder_temp("invalid_objectives")?;

    let malformed_form = folder.join("mal_forme.yaml");
    write_text(&malformed_form, "objectifs: [ {\n  - : ]\n")?;
    let error = load_objectives(&malformed_form).err();
    assert!(
        matches!(error, Some(BenchError::Yaml { .. })),
        "YAML mal formé : {error:?}"
    );

    let direction_unknown = folder.join("sens_inconnu.yaml");
    write_text(
        &direction_unknown,
        "objectifs:\n  - id: BRIEF-PERF-1\n    description: d\n    mesure: m\n    seuil: 1\n    unite: s\n    direction: au_hasard\n    jalon: J8\n",
    )?;
    let error = load_objectives(&direction_unknown).err();
    assert!(
        matches!(error, Some(BenchError::Yaml { .. })),
        "sens inconnu : {error:?}"
    );

    let without_key = folder.join("sans_cle.yaml");
    write_text(&without_key, "autre_chose: []\n")?;
    let error = load_objectives(&without_key).err();
    assert!(
        matches!(error, Some(BenchError::Yaml { .. })),
        "clé `objectifs` absente : {error:?}"
    );
    Ok(())
}

#[test]
fn absent_files_give_read() -> Res {
    // exigence: BRIEF-PERF-10
    let folder = folder_temp("fichiers_absents")?;
    let absent = folder.join("absent.yaml");
    assert!(matches!(
        load_objectives(&absent),
        Err(BenchError::Read { .. })
    ));
    assert!(matches!(
        MeasureResults::do_load(&absent),
        Err(BenchError::Read { .. })
    ));
    assert!(matches!(
        MeasureScenario::do_load(&absent),
        Err(BenchError::Read { .. })
    ));
    Ok(())
}

// ------------------------------------------------------------------ median

#[test]
fn median_odd_even_empty() {
    // exigence: BRIEF-PERF-10
    assert_eq!(measure("m", PP, &[3.0, 1.0, 100.0]).median(), Some(3.0));
    assert_eq!(measure("m", PP, &[1.0, 2.0, 3.0, 4.0]).median(), Some(2.5));
    assert_eq!(measure("m", PP, &[4.0, 1.0, 3.0, 2.0]).median(), Some(2.5));
    assert_eq!(measure("m", PP, &[7.0]).median(), Some(7.0));
    assert_eq!(measure("m", PG, &[]).median(), None);
}

// ------------------------------------------------------------------ relative difference

#[test]
fn relative_drift_direction() {
    // exigence: BRIEF-PERF-10
    let near = |a: f64, b: f64| (a - b).abs() < 1e-12;
    assert!(near(relative_drift(100.0, 105.0, PP), 0.05));
    assert!(near(relative_drift(100.0, 95.0, PG), 0.05));
    assert!(near(relative_drift(100.0, 90.0, PP), -0.10));
    // Inverted directions: a larger value is an improvement for `PG`, a regression for `PP`.
    assert!(near(relative_drift(100.0, 105.0, PG), -0.05));
    assert!(near(relative_drift(100.0, 95.0, PP), -0.05));
    // Values computed by hand.
    assert!(near(relative_drift(8.0, 10.0, PP), 0.25));
    assert!(near(relative_drift(8.0, 6.0, PG), 0.25));
    assert!(near(relative_drift(200.0, 100.0, PP), -0.5));
    assert!(near(relative_drift(4.0, 12.0, PG), -2.0));
}

#[test]
fn relative_drift_reference_zero() {
    // exigence: BRIEF-PERF-10
    assert_eq!(relative_drift(0.0, 5.0, PP), f64::INFINITY);
    assert_eq!(relative_drift(0.0, 0.0, PP), 0.0);
    assert_eq!(relative_drift(0.0, -1.0, PP), f64::NEG_INFINITY);
    assert_eq!(relative_drift(0.0, 5.0, PG), f64::NEG_INFINITY);
    assert_eq!(relative_drift(0.0, 0.0, PG), 0.0);
    assert_eq!(relative_drift(0.0, -1.0, PG), f64::INFINITY);
}

#[test]
fn relative_drift_nan() {
    // exigence: BRIEF-PERF-10
    assert!(relative_drift(f64::NAN, 1.0, PP).is_nan());
    assert!(relative_drift(1.0, f64::NAN, PP).is_nan());
    assert!(relative_drift(f64::NAN, 1.0, PG).is_nan());
    assert!(relative_drift(1.0, f64::NAN, PG).is_nan());
    assert!(relative_drift(0.0, f64::NAN, PP).is_nan());
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        max_shrink_iters: 0,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_ecart_nul(r in 0.001f64..1.0e6) {
        // exigence: BRIEF-PERF-10
        prop_assert_eq!(relative_drift(r, r, PP), 0.0);
        prop_assert_eq!(relative_drift(r, r, PG), 0.0);
    }

    #[test]
    fn prop_ecart_monotone(r in 1.0f64..1.0e6, n1 in 0.0f64..1.0e6, delta in 1.0f64..1.0e6) {
        // exigence: BRIEF-PERF-10
        let n2 = n1 + delta;
        prop_assert!(relative_drift(r, n1, PP) < relative_drift(r, n2, PP));
        prop_assert!(relative_drift(r, n1, PG) > relative_drift(r, n2, PG));
    }
}

// ------------------------------------------------------------------ regression detection

#[test]
fn regression_exactly_5() -> Res {
    // exigence: BRIEF-PERF-10
    // 5.0 % passes, in both measurement directions.
    let regressions = detect_regressions(&single(PP, 100.0), &single(PP, 105.0), 0.05)?;
    assert!(
        regressions.is_empty(),
        "105 contre 100 (plus petit meilleur) : {regressions:?}"
    );
    let regressions = detect_regressions(&single(PG, 100.0), &single(PG, 95.0), 0.05)?;
    assert!(
        regressions.is_empty(),
        "95 contre 100 (plus grand meilleur) : {regressions:?}"
    );
    // Other values at exactly 5 %, computed by hand: 4/80 and 10/200.
    let regressions = detect_regressions(&single(PP, 80.0), &single(PP, 84.0), 0.05)?;
    assert!(regressions.is_empty(), "84 contre 80 : {regressions:?}");
    let regressions = detect_regressions(&single(PG, 200.0), &single(PG, 190.0), 0.05)?;
    assert!(
        regressions.is_empty(),
        "190 contre 200 (plus grand meilleur) : {regressions:?}"
    );
    Ok(())
}

#[test]
fn regression_beyond_5() -> Res {
    // exigence: BRIEF-PERF-10
    let regressions = detect_regressions(&single(PP, 100.0), &single(PP, 105.01), 0.05)?;
    assert_eq!(regressions.len(), 1, "{regressions:?}");
    assert_eq!(regressions[0].measure, "m1");
    assert_eq!(regressions[0].reference, 100.0);
    assert_eq!(regressions[0].new_value, Some(105.01));
    let drift = regressions[0]
        .relative_drift
        .ok_or("écart relatif absent")?;
    assert!((drift - 0.0501).abs() < 1e-9, "écart {drift}");

    // "Higher is better" direction: 94.99 against 100 is a 5.01 % regression.
    let regressions = detect_regressions(&single(PG, 100.0), &single(PG, 94.99), 0.05)?;
    assert_eq!(regressions.len(), 1, "{regressions:?}");
    assert_eq!(regressions[0].new_value, Some(94.99));
    let drift = regressions[0]
        .relative_drift
        .ok_or("écart relatif absent")?;
    assert!((drift - 0.0501).abs() < 1e-9, "écart {drift}");

    // Other reference: 10.02 / 200 = 5.01 %.
    let regressions = detect_regressions(&single(PP, 200.0), &single(PP, 210.02), 0.05)?;
    assert_eq!(regressions.len(), 1, "{regressions:?}");
    Ok(())
}

#[test]
fn regression_threshold_parameter() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detect_regressions(&single(PP, 100.0), &single(PP, 110.0), 0.10)?.is_empty());
    assert_eq!(
        detect_regressions(&single(PP, 100.0), &single(PP, 110.01), 0.10)?.len(),
        1
    );
    assert_eq!(
        detect_regressions(&single(PP, 100.0), &single(PP, 100.5), 0.0)?.len(),
        1
    );
    assert!(detect_regressions(&single(PP, 100.0), &single(PP, 100.0), 0.0)?.is_empty());
    Ok(())
}

#[test]
fn regression_median_not_average() -> Res {
    // exigence: BRIEF-PERF-10
    // Median 100 on both sides; the mean of the new campaign would be 400.
    let reference = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[100.0, 100.0, 100.0])],
    );
    let new = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[100.0, 100.0, 1000.0])],
    );
    assert!(detect_regressions(&reference, &new, 0.05)?.is_empty());

    // Median 100 against 100; the mean of the reference would be 67, that of the new one 100.
    let reference = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[1.0, 100.0, 100.0])],
    );
    let new = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[100.0, 100.0, 100.0])],
    );
    assert!(detect_regressions(&reference, &new, 0.05)?.is_empty());

    // Unsorted samples: median of [300, 200, 100] = 200, neither the first nor the last.
    let reference = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[200.0, 200.0, 200.0])],
    );
    let new = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[300.0, 200.0, 100.0])],
    );
    assert!(detect_regressions(&reference, &new, 0.05)?.is_empty());

    // Median of [300, 230, 100] = 230 against 200: a 15 % regression.
    let reference = results(Profile::Small, "m", vec![measure("m1", PP, &[200.0])]);
    let new = results(
        Profile::Small,
        "m",
        vec![measure("m1", PP, &[300.0, 230.0, 100.0])],
    );
    let regressions = detect_regressions(&reference, &new, 0.05)?;
    assert_eq!(regressions.len(), 1, "{regressions:?}");
    assert_eq!(regressions[0].reference, 200.0);
    assert_eq!(regressions[0].new_value, Some(230.0));
    let drift = regressions[0]
        .relative_drift
        .ok_or("écart relatif absent")?;
    assert!((drift - 0.15).abs() < 1e-9, "écart {drift}");
    Ok(())
}

#[test]
fn improvement() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detect_regressions(&single(PP, 100.0), &single(PP, 50.0), 0.05)?.is_empty());
    assert!(detect_regressions(&single(PG, 100.0), &single(PG, 150.0), 0.05)?.is_empty());
    assert!(detect_regressions(&single(PP, 100.0), &single(PP, 100.0), 0.05)?.is_empty());
    Ok(())
}

#[test]
fn several_measures_only_regressions_listed() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = results(
        Profile::Big,
        "m",
        vec![
            measure("a", PP, &[100.0]),
            measure("b", PP, &[100.0]),
            measure("c", PG, &[100.0]),
            measure("d", PG, &[100.0]),
        ],
    );
    let new = results(
        Profile::Big,
        "m",
        vec![
            measure("a", PP, &[120.0]), // regression (20 %)
            measure("b", PP, &[105.0]), // 5 % exactly: not a regression
            measure("c", PG, &[80.0]),  // regression (20 %)
            measure("d", PG, &[500.0]), // improvement
        ],
    );
    let regressions = detect_regressions(&reference, &new, 0.05)?;
    let mut names: Vec<&str> = regressions.iter().map(|r| r.measure.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, vec!["a", "c"], "{regressions:?}");
    Ok(())
}

#[test]
fn measure_disappeared() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = results(
        Profile::Small,
        "m",
        vec![
            measure("presente", PP, &[10.0]),
            measure("disparue", PP, &[4.0, 6.0, 5.0]),
        ],
    );
    let new = results(Profile::Small, "m", vec![measure("presente", PP, &[10.0])]);
    let regressions = detect_regressions(&reference, &new, 0.05)?;
    assert_eq!(
        regressions,
        vec![nos_testkit::bench::Regression {
            measure: "disparue".to_string(),
            reference: 5.0,
            new_value: None,
            relative_drift: None,
        }]
    );
    Ok(())
}

#[test]
fn measure_new() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = results(Profile::Small, "m", vec![measure("ancienne", PP, &[10.0])]);
    let new = results(
        Profile::Small,
        "m",
        vec![
            measure("ancienne", PP, &[10.0]),
            measure("nouvelle", PP, &[9999.0]),
        ],
    );
    assert!(detect_regressions(&reference, &new, 0.05)?.is_empty());
    Ok(())
}

#[test]
fn regression_reference_zero() -> Res {
    // exigence: BRIEF-PERF-10
    // "Zero" objectives of the brief (non-concerned devices touched, outages): any value above 0
    // is a regression; 0 against 0 is not one.
    assert!(detect_regressions(&single(PP, 0.0), &single(PP, 0.0), 0.05)?.is_empty());
    assert!(detect_regressions(&single(PG, 0.0), &single(PG, 0.0), 0.05)?.is_empty());
    let regressions = detect_regressions(&single(PP, 0.0), &single(PP, 1.0), 0.05)?;
    assert_eq!(regressions.len(), 1, "{regressions:?}");
    assert_eq!(regressions[0].reference, 0.0);
    assert_eq!(regressions[0].new_value, Some(1.0));
    assert_eq!(regressions[0].relative_drift, Some(f64::INFINITY));
    Ok(())
}

#[test]
fn regression_nan_never() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detect_regressions(&single(PP, 100.0), &single(PP, f64::NAN), 0.05)?.is_empty());
    Ok(())
}

#[test]
fn reference_incompatible() {
    // exigence: BRIEF-PERF-10
    let reference = results(Profile::Small, "machine-a", vec![measure("m1", PP, &[1.0])]);

    let other_machine = results(Profile::Small, "machine-b", vec![measure("m1", PP, &[1.0])]);
    assert!(matches!(
        detect_regressions(&reference, &other_machine, 0.05),
        Err(BenchError::ReferenceIncompatible { .. })
    ));

    let other_profile = results(Profile::Big, "machine-a", vec![measure("m1", PP, &[1.0])]);
    assert!(matches!(
        detect_regressions(&reference, &other_profile, 0.05),
        Err(BenchError::ReferenceIncompatible { .. })
    ));

    // The commit is informational: it does not make the reference incompatible.
    let mut other_commit = reference.clone();
    other_commit.commit = "autre-commit".to_string();
    assert_eq!(
        detect_regressions(&reference, &other_commit, 0.05),
        Ok(vec![])
    );
}

// ------------------------------------------------------------------ results format

#[test]
fn round_trip_results() -> Res {
    // exigence: BRIEF-SIG-5
    let folder = folder_temp("round_trip")?;
    let original = MeasureResults {
        profile: Profile::Big,
        machine: "banc-1".to_string(),
        commit: "0123abc".to_string(),
        measures: vec![
            Measure {
                id: "alpha".into(),
                unit: "ms".into(),
                direction: PP,
                samples: vec![0.1 + 0.2, 12.5, 1234567.891],
            },
            Measure {
                id: "beta".into(),
                unit: "ratio".into(),
                direction: PG,
                samples: vec![5.0],
            },
            Measure {
                id: "gamma".into(),
                unit: "octets".into(),
                direction: PP,
                samples: vec![],
            },
        ],
    };
    let first = folder.join("premier.yaml");
    let second = folder.join("second.yaml");
    original.write(&first)?;
    assert_eq!(MeasureResults::do_load(&first)?, original);

    original.write(&second)?;
    assert_eq!(
        std::fs::read(&first)?,
        std::fs::read(&second)?,
        "deux écritures du même contenu"
    );

    // Rewriting of the re-read file: same bytes.
    let reread = MeasureResults::do_load(&first)?;
    let third = folder.join("troisieme.yaml");
    reread.write(&third)?;
    assert_eq!(std::fs::read(&first)?, std::fs::read(&third)?);
    Ok(())
}

#[test]
fn yaml_key_results() -> Res {
    // exigence: BRIEF-SIG-5
    let folder = folder_temp("cles_yaml")?;
    let file = folder.join("r.yaml");
    results(
        Profile::Small,
        "banc-1",
        vec![
            measure("alpha", PP, &[1.0, 2.0]),
            measure("beta", PG, &[3.0]),
        ],
    )
    .write(&file)?;
    let text = std::fs::read_to_string(&file)?;
    for expected in [
        "profile: petit",
        "machine: banc-1",
        "commit: commit-test",
        "mesures:",
        "id: alpha",
        "unite: ms",
        "direction: plus_petit_meilleur",
        "direction: plus_grand_meilleur",
        "echantillons:",
    ] {
        assert!(
            text.contains(expected),
            "« {expected} » absent de :\n{text}"
        );
    }

    let big_file = folder.join("gros.yaml");
    results(Profile::Big, "banc-1", vec![]).write(&big_file)?;
    assert!(std::fs::read_to_string(&big_file)?.contains("profile: gros"));
    Ok(())
}

#[test]
fn measures_results_sorted_by_id() -> Res {
    // exigence: BRIEF-SIG-5
    let folder = folder_temp("tri_id")?;
    let file = folder.join("r.yaml");
    let disorder = results(
        Profile::Small,
        "m",
        vec![
            measure("zeta", PP, &[1.0]),
            measure("alpha", PP, &[2.0]),
            measure("milieu", PG, &[3.0]),
        ],
    );
    disorder.write(&file)?;
    let text = std::fs::read_to_string(&file)?;
    let positions: Vec<usize> = ["id: alpha", "id: milieu", "id: zeta"]
        .iter()
        .map(|key| text.find(key).ok_or(format!("« {key} » absent")))
        .collect::<Result<_, _>>()?;
    assert!(
        positions[0] < positions[1] && positions[1] < positions[2],
        "ordre dans le fichier :\n{text}"
    );

    let reread = MeasureResults::do_load(&file)?;
    let ids: Vec<&str> = reread.measures.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, vec!["alpha", "milieu", "zeta"]);

    // The same content in another order gives the same file.
    let other = results(
        Profile::Small,
        "m",
        vec![
            measure("milieu", PG, &[3.0]),
            measure("zeta", PP, &[1.0]),
            measure("alpha", PP, &[2.0]),
        ],
    );
    let other_file = folder.join("autre.yaml");
    other.write(&other_file)?;
    assert_eq!(std::fs::read(&file)?, std::fs::read(&other_file)?);
    Ok(())
}

#[test]
fn error_results() -> Res {
    // exigence: BRIEF-SIG-5
    let folder = folder_temp("erreurs_resultats")?;

    let bad = folder.join("mauvais.yaml");
    write_text(&bad, "profile: [petit\nmachine: x: y\n")?;
    assert!(matches!(
        MeasureResults::do_load(&bad),
        Err(BenchError::Yaml { .. })
    ));

    let profile_unknown = folder.join("profil_inconnu.yaml");
    write_text(
        &profile_unknown,
        "profile: moyen\nmachine: m\ncommit: c\nmesures: []\n",
    )?;
    assert!(matches!(
        MeasureResults::do_load(&profile_unknown),
        Err(BenchError::Yaml { .. })
    ));

    // Writing into a folder instead of a file is impossible.
    let r = results(Profile::Small, "m", vec![]);
    assert!(matches!(r.write(&folder), Err(BenchError::Write { .. })));
    Ok(())
}

// ------------------------------------------------------------------ scenarios

#[test]
fn scenario_small_ledger() -> Res {
    // exigence: BRIEF-PERF-11
    let scenario = MeasureScenario::do_load(
        &root_repository()
            .join("bench")
            .join("scenarios")
            .join("petit.yaml"),
    )?;
    let find = |id: &str| -> Result<&MeasureDefinition, String> {
        scenario
            .measures
            .iter()
            .find(|d| d.id == id)
            .ok_or(format!("mesure {id} absente"))
    };

    let startup = find("sim_demarrage_flotte_1000")?;
    assert_eq!(startup.measure_type, "demarrage_flotte");
    assert_eq!(startup.parameters.get("nombre"), Some(&1000));
    assert_eq!(startup.parameters.get("lignes"), Some(&200));

    let memory = find("sim_memoire_flotte_1000")?;
    assert_eq!(memory.measure_type, "memoire_flotte");
    assert_eq!(memory.parameters.get("nombre"), Some(&1000));
    assert!(memory.parameters.contains_key("lignes"));

    let get_config = find("sim_traitement_get_config_10000_lignes")?;
    assert_eq!(get_config.measure_type, "traitement_get_config");
    assert_eq!(get_config.parameters.get("lignes"), Some(&10000));

    let edit_config = find("sim_traitement_edit_config")?;
    assert_eq!(edit_config.measure_type, "traitement_edit_config");
    assert!(edit_config.parameters.contains_key("lignes"));

    for id in [
        "sim_demarrage_flotte_1000",
        "sim_memoire_flotte_1000",
        "sim_traitement_get_config_10000_lignes",
        "sim_traitement_edit_config",
    ] {
        assert!(find(id)?.repetitions >= 5, "{id} : au moins 5 répétitions");
    }

    // Measurement identifiers are unique (key of the regression detection).
    let mut ids: Vec<&str> = scenario.measures.iter().map(|d| d.id.as_str()).collect();
    ids.sort_unstable();
    let prior = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), prior, "identifiants de mesure uniques");
    Ok(())
}

#[test]
fn scenario_load_from_temporary_file() -> Res {
    // exigence: BRIEF-PERF-11
    let folder = folder_temp("scenario_temporaire")?;
    let file = folder.join("scenario.yaml");
    write_text(&file, SCENARIO_REDUCED)?;
    let scenario = MeasureScenario::do_load(&file)?;
    let mut parameters_startup = BTreeMap::new();
    parameters_startup.insert("nombre".to_string(), 10);
    parameters_startup.insert("lignes".to_string(), 50);
    let mut parameters_get = BTreeMap::new();
    parameters_get.insert("lignes".to_string(), 100);
    assert_eq!(
        scenario,
        MeasureScenario {
            measures: vec![
                MeasureDefinition {
                    id: "m_demarrage".into(),
                    measure_type: "demarrage_flotte".into(),
                    parameters: parameters_startup,
                    repetitions: 3,
                },
                MeasureDefinition {
                    id: "m_get".into(),
                    measure_type: "traitement_get_config".into(),
                    parameters: parameters_get,
                    repetitions: 3,
                },
            ]
        }
    );

    let invalid = folder.join("invalide.yaml");
    write_text(&invalid, "mesures: [ {id: a, type: [\n")?;
    assert!(matches!(
        MeasureScenario::do_load(&invalid),
        Err(BenchError::Yaml { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn scenario_unknown_type() {
    // exigence: BRIEF-PERF-11
    let scenario = MeasureScenario {
        measures: vec![
            MeasureDefinition {
                id: "m_connue".into(),
                measure_type: "traitement_get_config".into(),
                parameters: BTreeMap::from([("lignes".to_string(), 10)]),
                repetitions: 1,
            },
            MeasureDefinition {
                id: "m_frob".into(),
                measure_type: "frob".into(),
                parameters: BTreeMap::new(),
                repetitions: 3,
            },
        ],
    };
    let outcome = execute_measures(&scenario, Profile::Small).await;
    match outcome {
        Err(BenchError::Execution { measure, .. }) => assert_eq!(measure, "m_frob"),
        other => panic!("ErreurBench::Execution attendue, obtenu {other:?}"),
    }
}

#[tokio::test]
async fn execute_small_reduced() -> Res {
    // exigence: BRIEF-PERF-11
    let folder = folder_temp("executer_reduit")?;
    let file = folder.join("scenario.yaml");
    write_text(&file, SCENARIO_REDUCED)?;
    let scenario = MeasureScenario::do_load(&file)?;
    let results = tokio::time::timeout(
        Duration::from_secs(30),
        execute_measures(&scenario, Profile::Small),
    )
    .await
    .map_err(|_| "plus de 30 s")??;
    assert_eq!(results.profile, Profile::Small);
    assert_eq!(results.measures.len(), 2);
    for id in ["m_demarrage", "m_get"] {
        let m = results
            .measures
            .iter()
            .find(|m| m.id == id)
            .ok_or(format!("mesure {id} absente"))?;
        assert_eq!(m.samples.len(), 3, "{id} : un échantillon par répétition");
        assert!(
            m.samples.iter().all(|v| v.is_finite() && *v > 0.0),
            "{id} : {:?}",
            m.samples
        );
        assert!(!m.unit.is_empty(), "{id} : unité renseignée");
        assert!(m.median().is_some_and(|v| v > 0.0));
    }
    Ok(())
}

#[tokio::test]
async fn execute_memory_and_edition_reduced() -> Res {
    // exigence: BRIEF-PERF-11
    let folder = folder_temp("executer_autres_types")?;
    let file = folder.join("scenario.yaml");
    write_text(
        &file,
        "mesures:\n  - id: m_memoire\n    type: memoire_flotte\n    parametres:\n      nombre: 5\n      lignes: 20\n    repetitions: 3\n  - id: m_edit\n    type: traitement_edit_config\n    parametres:\n      lignes: 50\n    repetitions: 3\n",
    )?;
    let scenario = MeasureScenario::do_load(&file)?;
    let results = tokio::time::timeout(
        Duration::from_secs(30),
        execute_measures(&scenario, Profile::Big),
    )
    .await
    .map_err(|_| "plus de 30 s")??;
    assert_eq!(results.profile, Profile::Big);
    assert_eq!(results.measures.len(), 2);
    for id in ["m_memoire", "m_edit"] {
        let m = results
            .measures
            .iter()
            .find(|m| m.id == id)
            .ok_or(format!("mesure {id} absente"))?;
        assert_eq!(m.samples.len(), 3, "{id}");
        assert!(
            m.samples.iter().all(|v| v.is_finite() && *v >= 0.0),
            "{id} : {:?}",
            m.samples
        );
        if id == "m_edit" {
            assert!(
                m.samples.iter().all(|v| *v > 0.0),
                "{id} : durée strictement positive : {:?}",
                m.samples
            );
        }
        assert!(!m.unit.is_empty(), "{id} : unité renseignée");
    }
    Ok(())
}

// ------------------------------------------------------------------ objectives status

#[test]
fn objectives_state_reached_not_reached_not_measured() {
    // exigence: BRIEF-SIG-5
    let objectives = vec![
        objective("BRIEF-PERF-1", "m_ok", 10.0, PP),
        objective("BRIEF-PERF-2", "m_ko", 10.0, PP),
        objective("BRIEF-PERF-3", "m_absente", 10.0, PP),
        objective("BRIEF-PERF-4", "m_egal_pp", 10.0, PP),
        objective("BRIEF-PERF-9", "m_egal_pg", 5.0, PG),
        objective("BRIEF-PERF-9", "m_sous_pg", 5.0, PG),
        objective("BRIEF-PERF-5", "m_vide", 10.0, PP),
    ];
    let r = results(
        Profile::Small,
        "m",
        vec![
            measure("m_ok", PP, &[8.0, 9.0, 100.0]), // median 9; the mean (39) would exceed the threshold
            measure("m_ko", PP, &[11.0, 12.0, 13.0]), // median 12
            measure("m_egal_pp", PP, &[10.0]),       // equality included
            measure("m_egal_pg", PG, &[5.0, 5.0, 5.0]), // equality included
            measure("m_sous_pg", PG, &[4.99]),       // below the threshold
            measure("m_vide", PP, &[]),              // no sample
            measure("hors_objectif", PP, &[1.0]),
        ],
    );
    let expected = vec![
        ("m_ok".to_string(), ObjectiveState::Reached { value: 9.0 }),
        (
            "m_ko".to_string(),
            ObjectiveState::NotReached { value: 12.0 },
        ),
        ("m_absente".to_string(), ObjectiveState::NotMeasured),
        (
            "m_egal_pp".to_string(),
            ObjectiveState::Reached { value: 10.0 },
        ),
        (
            "m_egal_pg".to_string(),
            ObjectiveState::Reached { value: 5.0 },
        ),
        (
            "m_sous_pg".to_string(),
            ObjectiveState::NotReached { value: 4.99 },
        ),
        ("m_vide".to_string(), ObjectiveState::NotMeasured),
    ];
    assert_eq!(objectives_state(&r, &objectives), expected);
}

#[test]
fn objectives_state_thresholds_brief() -> Res {
    // exigence: BRIEF-PERF-6, BRIEF-PERF-9
    let objectives = load_objectives(&file_objectives_delivered())?;

    // Nothing measured: the 13 objectives, in file order, designated by their measure.
    let empty = results(Profile::Big, "m", vec![]);
    let states = objectives_state(&empty, &objectives);
    assert_eq!(states.len(), 13);
    for (objective, (name, state)) in objectives.iter().zip(&states) {
        assert_eq!(name, &objective.measure);
        assert_eq!(state, &ObjectiveState::NotMeasured);
    }

    // Exact thresholds from the brief: 30 s for startup, ratio 5 for drift.
    let r = results(
        Profile::Big,
        "m",
        vec![
            measure("demarrage_10000", PP, &[30.0]),
            measure("nso_ratio_ecarts", PG, &[4.99]),
            measure("nso_ratio_modif_service", PG, &[5.0]),
            measure(
                "service_modif_equipements_non_concernes_touches",
                PP,
                &[1.0],
            ),
        ],
    );
    let states: BTreeMap<String, ObjectiveState> =
        objectives_state(&r, &objectives).into_iter().collect();
    assert_eq!(
        states["demarrage_10000"],
        ObjectiveState::Reached { value: 30.0 }
    );
    assert_eq!(
        states["nso_ratio_ecarts"],
        ObjectiveState::NotReached { value: 4.99 }
    );
    assert_eq!(
        states["nso_ratio_modif_service"],
        ObjectiveState::Reached { value: 5.0 }
    );
    assert_eq!(
        states["service_modif_equipements_non_concernes_touches"],
        ObjectiveState::NotReached { value: 1.0 }
    );
    assert_eq!(
        states["synchro_1000x50000_lignes"],
        ObjectiveState::NotMeasured
    );
    Ok(())
}

// ------------------------------------------------------------------ binary nos-bench

/// Prepares a working directory with the reduced scenario; returns (directory, scenario path).
fn prepare(name: &str) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let folder = folder_temp(name)?;
    let scenario = folder.join("scenario.yaml");
    write_text(&scenario, SCENARIO_REDUCED)?;
    Ok((folder, scenario))
}

#[test]
fn binary_without_reference() -> Res {
    // exigence: BRIEF-PERF-11
    let (folder, scenario) = prepare("bin_sans_reference")?;
    let file_output = folder.join("sortie.yaml");
    let output = launch(
        &[
            args(&["--small", "--scenarios"]),
            vec![path_text(&scenario)?],
            args(&["--output"]),
            vec![path_text(&file_output)?],
            args(&["--machine", "machine-test", "--commit", "abc123"]),
        ]
        .concat(),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 0, "{}", output.text);
    assert!(
        output.text.to_lowercase().contains("aucune référence"),
        "{}",
        output.text
    );
    let writes_done = MeasureResults::do_load(&file_output)?;
    assert_eq!(writes_done.profile, Profile::Small);
    assert_eq!(writes_done.machine, "machine-test");
    assert_eq!(writes_done.commit, "abc123");
    let mut ids: Vec<&str> = writes_done.measures.iter().map(|m| m.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["m_demarrage", "m_get"]);
    assert!(writes_done.measures.iter().all(|m| m.samples.len() == 3));
    Ok(())
}

#[test]
fn binary_machine_default_and_option() -> Res {
    // exigence: BRIEF-PERF-11
    let (folder, scenario) = prepare("bin_machine")?;
    let sc = path_text(&scenario)?;

    // Without `--machine`: the NOS_BENCH_MACHINE variable.
    let from_env = folder.join("env.yaml");
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &path_text(&from_env)?,
        ]),
        &folder,
        Some("machine-env"),
    )?;
    assert_eq!(output.code, 0, "{}", output.text);
    assert_eq!(MeasureResults::do_load(&from_env)?.machine, "machine-env");

    // `--machine` takes precedence over the variable.
    let from_option = folder.join("option.yaml");
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &path_text(&from_option)?,
            "--machine",
            "machine-option",
        ]),
        &folder,
        Some("machine-env"),
    )?;
    assert_eq!(output.code, 0, "{}", output.text);
    assert_eq!(
        MeasureResults::do_load(&from_option)?.machine,
        "machine-option"
    );
    Ok(())
}

#[test]
fn binary_default_output() -> Res {
    // exigence: BRIEF-PERF-11
    let (folder, scenario) = prepare("bin_sortie_defaut")?;
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &path_text(&scenario)?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 0, "{}", output.text);
    let expected = folder
        .join("bench")
        .join("resultats")
        .join("local")
        .join("petit.yaml");
    assert_eq!(MeasureResults::do_load(&expected)?.profile, Profile::Small);
    Ok(())
}

#[test]
fn binary_without_regression_with_reference() -> Res {
    // exigence: BRIEF-PERF-10
    let (folder, scenario) = prepare("bin_sans_recul")?;
    // Reference 1 000 000 times larger: the new campaign is an improvement.
    let reference = folder.join("reference.yaml");
    write_reference(
        &reference,
        "petit",
        "m",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &path_text(&scenario)?,
            "--output",
            &path_text(&folder.join("sortie.yaml"))?,
            "--reference",
            &path_text(&reference)?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 0, "{}", output.text);
    assert!(folder.join("sortie.yaml").is_file());
    Ok(())
}

#[test]
fn binary_regression() -> Res {
    // exigence: BRIEF-PERF-10
    let (folder, scenario) = prepare("bin_recul")?;
    let sc = path_text(&scenario)?;

    // First campaign, without reference.
    let first = folder.join("premier.yaml");
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &path_text(&first)?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 0, "{}", output.text);

    // Fabricated reference: medians 10 times better (smaller if "smaller is better").
    let mut reference = MeasureResults::do_load(&first)?;
    for m in &mut reference.measures {
        let factor = if m.direction == PP { 0.1 } else { 10.0 };
        for v in &mut m.samples {
            *v *= factor;
        }
    }
    let reference_file = folder.join("reference.yaml");
    reference.write(&reference_file)?;

    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &path_text(&folder.join("second.yaml"))?,
            "--reference",
            &path_text(&reference_file)?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 1, "{}", output.text);
    assert!(output.text.contains("m_demarrage"), "{}", output.text);
    assert!(output.text.contains("m_get"), "{}", output.text);
    Ok(())
}

#[test]
fn binary_default_reference_biggest_number() -> Res {
    // exigence: BRIEF-PERF-10
    let (folder, scenario) = prepare("bin_reference_defaut")?;
    let milestones = folder.join("bench").join("resultats");
    // j2 and j9: references where no regression is possible; j10: a reference nothing can beat.
    // Only the highest number (10, and not "j9" in alphabetical order) gives a regression check.
    for (name, value) in [("j2", 1.0e9), ("j9", 1.0e9), ("j10", 1.0e-9)] {
        std::fs::create_dir_all(milestones.join(name))?;
        write_reference(
            &milestones.join(name).join("petit.yaml"),
            "petit",
            "m",
            &[("m_demarrage", value), ("m_get", value)],
        )?;
    }
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &path_text(&scenario)?,
            "--output",
            &path_text(&folder.join("s.yaml"))?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 1, "{}", output.text);
    Ok(())
}

#[test]
fn binary_incompatible() -> Res {
    // exigence: BRIEF-PERF-10
    let (folder, scenario) = prepare("bin_incompatible")?;
    let sc = path_text(&scenario)?;
    let file_output = path_text(&folder.join("sortie.yaml"))?;

    // Other machine.
    let other_machine = folder.join("autre_machine.yaml");
    write_reference(
        &other_machine,
        "petit",
        "machine-reference",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &file_output,
            "--reference",
            &path_text(&other_machine)?,
            "--machine",
            "machine-courante",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 3, "{}", output.text);

    // Other profile, same machine.
    let other_profile = folder.join("autre_profil.yaml");
    write_reference(
        &other_profile,
        "gros",
        "m",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &sc,
            "--output",
            &file_output,
            "--reference",
            &path_text(&other_profile)?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 3, "{}", output.text);
    Ok(())
}

#[test]
fn binary_usage() -> Res {
    // exigence: BRIEF-PERF-11
    let folder = folder_temp("bin_usage")?;
    // Neither `--small` nor `--bulk`: usage error (code 2) whose message recalls both profiles.
    let output = launch(&[], &folder, None)?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(
        output.text.contains("--small") && output.text.contains("--bulk"),
        "{}",
        output.text
    );

    let output = launch(&args(&["--machine", "m"]), &folder, None)?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(
        output.text.contains("--small") && output.text.contains("--bulk"),
        "{}",
        output.text
    );
    Ok(())
}

#[test]
fn binary_usage_unknown_option_or_without_value() -> Res {
    // exigence: BRIEF-PERF-11
    let (folder, scenario) = prepare("bin_usage_option")?;
    let output = launch(
        &args(&["--small", "--scenarios", &path_text(&scenario)?, "--bogus"]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(output.text.contains("--bogus"), "{}", output.text);
    assert!(
        !folder.join("bench").exists(),
        "rien ne doit être écrit après une erreur d'usage"
    );

    let output = launch(&args(&["--small", "--scenarios"]), &folder, None)?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(output.text.contains("--scenarios"), "{}", output.text);
    Ok(())
}

#[test]
fn binary_files_absent() -> Res {
    // exigence: BRIEF-PERF-11
    let (folder, scenario) = prepare("bin_fichiers_absents")?;

    // Missing scenario: execution error (code 2) that names the file.
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &path_text(&folder.join("scenario_absent.yaml"))?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(
        output.text.contains("scenario_absent.yaml"),
        "{}",
        output.text
    );

    // Missing reference: error (code 2), not "no reference" nor an incompatible reference.
    let output = launch(
        &args(&[
            "--small",
            "--scenarios",
            &path_text(&scenario)?,
            "--output",
            &path_text(&folder.join("sortie.yaml"))?,
            "--reference",
            &path_text(&folder.join("reference_absente.yaml"))?,
            "--machine",
            "m",
        ]),
        &folder,
        None,
    )?;
    assert_eq!(output.code, 2, "{}", output.text);
    assert!(
        output.text.contains("reference_absente.yaml"),
        "{}",
        output.text
    );
    Ok(())
}
