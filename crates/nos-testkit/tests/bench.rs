//! Tests d'acceptation verrouillés de WP019 : squelette des mesures (`bench`), objectifs du brief,
//! détection de recul de 5 % et binaire `nos-bench`.
//!
//! Ces tests ne s'appuient que sur les signatures publiques du contrat
//! (`contrats/nos-testkit/testkit.md`, §10, §11 et §13). Ils échouent tant que WP019 n'est pas écrit.
//! Les fichiers d'entrée sont écrits par les tests dans un dossier temporaire ; seuls
//! `bench/objectifs.yaml` et `bench/scenarios/petit.yaml` sont lus dans le dépôt.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nos_testkit::bench::{
    DefinitionMesure, ErreurBench, EtatObjectif, Mesure, Objectif, Profil, ResultatsMesures,
    ScenarioMesures, SensMesure, charger_objectifs, detecter_reculs, ecart_relatif, etat_objectifs,
    executer_mesures,
};
use proptest::prelude::*;

type Res = Result<(), Box<dyn Error>>;

const PP: SensMesure = SensMesure::PlusPetitMeilleur;
const PG: SensMesure = SensMesure::PlusGrandMeilleur;

// ------------------------------------------------------------------ aides

fn racine_depot() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

fn dossier_temp(nom: &str) -> Result<PathBuf, std::io::Error> {
    let dossier =
        std::env::temp_dir().join(format!("nos-testkit-bench-{}-{nom}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dossier);
    std::fs::create_dir_all(&dossier)?;
    Ok(dossier)
}

fn texte_chemin(chemin: &Path) -> Result<String, Box<dyn Error>> {
    Ok(chemin.to_str().ok_or("chemin non UTF-8")?.to_string())
}

fn mesure(id: &str, sens: SensMesure, echantillons: &[f64]) -> Mesure {
    Mesure {
        id: id.to_string(),
        unite: "ms".to_string(),
        sens,
        echantillons: echantillons.to_vec(),
    }
}

fn resultats(profil: Profil, machine: &str, mesures: Vec<Mesure>) -> ResultatsMesures {
    ResultatsMesures {
        profil,
        machine: machine.to_string(),
        commit: "commit-test".to_string(),
        mesures,
    }
}

/// Résultats « petit » de la machine `m` avec une seule mesure `m1` (un échantillon).
fn un_seul(sens: SensMesure, valeur: f64) -> ResultatsMesures {
    resultats(Profil::Petit, "m", vec![mesure("m1", sens, &[valeur])])
}

fn objectif(id: &str, mesure: &str, seuil: f64, sens: SensMesure) -> Objectif {
    Objectif {
        id: id.to_string(),
        description: format!("objectif {id}"),
        mesure: mesure.to_string(),
        seuil,
        unite: "s".to_string(),
        sens,
        jalon: "J8".to_string(),
    }
}

fn fichier_objectifs_livre() -> PathBuf {
    racine_depot().join("bench").join("objectifs.yaml")
}

/// Les 13 lignes du tableau FIXÉ : (id, mesure, seuil, unité, sens).
fn tableau_fixe() -> Vec<(&'static str, &'static str, f64, &'static str, SensMesure)> {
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

const SCENARIO_REDUIT: &str = "\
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

fn ecrire_texte(chemin: &Path, texte: &str) -> Result<(), std::io::Error> {
    std::fs::write(chemin, texte)
}

/// Écrit à la main un fichier de résultats (trois échantillons identiques par mesure), pour ne
/// pas dépendre de `ResultatsMesures::ecrire`.
fn ecrire_reference(
    chemin: &Path,
    profil: &str,
    machine: &str,
    mesures: &[(&str, f64)],
) -> Result<(), std::io::Error> {
    let mut texte = format!("profil: {profil}\nmachine: {machine}\ncommit: reference\nmesures:\n");
    for (id, valeur) in mesures {
        texte.push_str(&format!(
            "  - id: {id}\n    unite: ms\n    sens: plus_petit_meilleur\n    echantillons: [{v:.12}, {v:.12}, {v:.12}]\n",
            v = valeur
        ));
    }
    std::fs::write(chemin, texte)
}

struct Sortie {
    code: i32,
    texte: String,
}

/// Lance `nos-bench` dans `cwd`. `NOS_BENCH_MACHINE` est retirée de l'environnement sauf si `env_machine` la fixe.
fn lancer(
    args: &[String],
    cwd: &Path,
    env_machine: Option<&str>,
) -> Result<Sortie, Box<dyn Error>> {
    let mut commande = Command::new(env!("CARGO_BIN_EXE_nos-bench"));
    commande
        .args(args)
        .current_dir(cwd)
        .env_remove("NOS_BENCH_MACHINE");
    if let Some(machine) = env_machine {
        commande.env("NOS_BENCH_MACHINE", machine);
    }
    let sortie = commande.output()?;
    let code = sortie
        .status
        .code()
        .ok_or("nos-bench terminé par un signal")?;
    let texte = format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    );
    Ok(Sortie { code, texte })
}

fn args(liste: &[&str]) -> Vec<String> {
    liste.iter().map(|s| (*s).to_string()).collect()
}

// ------------------------------------------------------------------ objectifs

#[test]
fn objectifs_du_brief() -> Res {
    // exigence: BRIEF-PERF-1, BRIEF-PERF-2, BRIEF-PERF-3, BRIEF-PERF-4, BRIEF-PERF-5, BRIEF-PERF-6, BRIEF-PERF-7, BRIEF-PERF-8, BRIEF-PERF-9
    let objectifs = charger_objectifs(&fichier_objectifs_livre())?;
    let attendu = tableau_fixe();
    assert_eq!(objectifs.len(), 13);
    for (id, nom_mesure, seuil, unite, sens) in &attendu {
        let trouves: Vec<&Objectif> = objectifs
            .iter()
            .filter(|o| o.mesure == *nom_mesure)
            .collect();
        assert_eq!(
            trouves.len(),
            1,
            "mesure {nom_mesure} : une seule ligne attendue"
        );
        let o = trouves[0];
        assert_eq!(o.id, *id, "id de {nom_mesure}");
        assert_eq!(o.seuil, *seuil, "seuil de {nom_mesure}");
        assert_eq!(o.unite, *unite, "unité de {nom_mesure}");
        assert_eq!(o.sens, *sens, "sens de {nom_mesure}");
        assert_eq!(o.jalon, "J8", "jalon de {nom_mesure}");
    }
    // Chaque BRIEF-PERF-1 à 9 apparaît au moins une fois.
    for n in 1..=9 {
        let id = format!("BRIEF-PERF-{n}");
        assert!(objectifs.iter().any(|o| o.id == id), "{id} absent");
    }
    Ok(())
}

#[test]
fn objectifs_valides_dossier_temporaire() -> Res {
    // exigence: BRIEF-PERF-10
    let dossier = dossier_temp("objectifs_valides")?;
    let fichier = dossier.join("objectifs.yaml");
    ecrire_texte(
        &fichier,
    )?;
    let objectifs = charger_objectifs(&fichier)?;
    assert_eq!(
        objectifs,
        vec![
            Objectif {
                id: "BRIEF-PERF-1".into(),
                description: "Vérification des écarts".into(),
                mesure: "m_ecarts".into(),
                seuil: 120.0,
                unite: "s".into(),
                sens: PP,
                jalon: "J8".into(),
            },
            Objectif {
                id: "BRIEF-PERF-9".into(),
                mesure: "m_ratio".into(),
                seuil: 2.5,
                unite: "ratio".into(),
                sens: PG,
                jalon: "J8".into(),
            },
        ]
    );
    Ok(())
}

#[test]
fn objectifs_invalides() -> Res {
    // exigence: BRIEF-PERF-10
    let dossier = dossier_temp("objectifs_invalides")?;

    let mal_forme = dossier.join("mal_forme.yaml");
    ecrire_texte(&mal_forme, "objectifs: [ {\n  - : ]\n")?;
    let erreur = charger_objectifs(&mal_forme).err();
    assert!(
        matches!(erreur, Some(ErreurBench::Yaml { .. })),
        "YAML mal formé : {erreur:?}"
    );

    let sens_inconnu = dossier.join("sens_inconnu.yaml");
    ecrire_texte(
        &sens_inconnu,
        "objectifs:\n  - id: BRIEF-PERF-1\n    description: d\n    mesure: m\n    seuil: 1\n    unite: s\n    sens: au_hasard\n    jalon: J8\n",
    )?;
    let erreur = charger_objectifs(&sens_inconnu).err();
    assert!(
        matches!(erreur, Some(ErreurBench::Yaml { .. })),
        "sens inconnu : {erreur:?}"
    );

    let sans_cle = dossier.join("sans_cle.yaml");
    ecrire_texte(&sans_cle, "autre_chose: []\n")?;
    let erreur = charger_objectifs(&sans_cle).err();
    assert!(
        matches!(erreur, Some(ErreurBench::Yaml { .. })),
        "clé `objectifs` absente : {erreur:?}"
    );
    Ok(())
}

#[test]
fn fichiers_absents_donnent_lecture() -> Res {
    // exigence: BRIEF-PERF-10
    let dossier = dossier_temp("fichiers_absents")?;
    let absent = dossier.join("absent.yaml");
    assert!(matches!(
        charger_objectifs(&absent),
        Err(ErreurBench::Lecture { .. })
    ));
    assert!(matches!(
        ResultatsMesures::charger(&absent),
        Err(ErreurBench::Lecture { .. })
    ));
    assert!(matches!(
        ScenarioMesures::charger(&absent),
        Err(ErreurBench::Lecture { .. })
    ));
    Ok(())
}

// ------------------------------------------------------------------ médiane

#[test]
fn mediane_impaire_paire_vide() {
    // exigence: BRIEF-PERF-10
    assert_eq!(mesure("m", PP, &[3.0, 1.0, 100.0]).mediane(), Some(3.0));
    assert_eq!(mesure("m", PP, &[1.0, 2.0, 3.0, 4.0]).mediane(), Some(2.5));
    assert_eq!(mesure("m", PP, &[4.0, 1.0, 3.0, 2.0]).mediane(), Some(2.5));
    assert_eq!(mesure("m", PP, &[7.0]).mediane(), Some(7.0));
    assert_eq!(mesure("m", PG, &[]).mediane(), None);
}

// ------------------------------------------------------------------ écart relatif

#[test]
fn ecart_relatif_sens() {
    // exigence: BRIEF-PERF-10
    let proche = |a: f64, b: f64| (a - b).abs() < 1e-12;
    assert!(proche(ecart_relatif(100.0, 105.0, PP), 0.05));
    assert!(proche(ecart_relatif(100.0, 95.0, PG), 0.05));
    assert!(proche(ecart_relatif(100.0, 90.0, PP), -0.10));
    // Sens inversés : une valeur plus grande est une amélioration pour `PG`, un recul pour `PP`.
    assert!(proche(ecart_relatif(100.0, 105.0, PG), -0.05));
    assert!(proche(ecart_relatif(100.0, 95.0, PP), -0.05));
    // Valeurs calculées à la main.
    assert!(proche(ecart_relatif(8.0, 10.0, PP), 0.25));
    assert!(proche(ecart_relatif(8.0, 6.0, PG), 0.25));
    assert!(proche(ecart_relatif(200.0, 100.0, PP), -0.5));
    assert!(proche(ecart_relatif(4.0, 12.0, PG), -2.0));
}

#[test]
fn ecart_relatif_reference_zero() {
    // exigence: BRIEF-PERF-10
    assert_eq!(ecart_relatif(0.0, 5.0, PP), f64::INFINITY);
    assert_eq!(ecart_relatif(0.0, 0.0, PP), 0.0);
    assert_eq!(ecart_relatif(0.0, -1.0, PP), f64::NEG_INFINITY);
    assert_eq!(ecart_relatif(0.0, 5.0, PG), f64::NEG_INFINITY);
    assert_eq!(ecart_relatif(0.0, 0.0, PG), 0.0);
    assert_eq!(ecart_relatif(0.0, -1.0, PG), f64::INFINITY);
}

#[test]
fn ecart_relatif_nan() {
    // exigence: BRIEF-PERF-10
    assert!(ecart_relatif(f64::NAN, 1.0, PP).is_nan());
    assert!(ecart_relatif(1.0, f64::NAN, PP).is_nan());
    assert!(ecart_relatif(f64::NAN, 1.0, PG).is_nan());
    assert!(ecart_relatif(1.0, f64::NAN, PG).is_nan());
    assert!(ecart_relatif(0.0, f64::NAN, PP).is_nan());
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
        prop_assert_eq!(ecart_relatif(r, r, PP), 0.0);
        prop_assert_eq!(ecart_relatif(r, r, PG), 0.0);
    }

    #[test]
    fn prop_ecart_monotone(r in 1.0f64..1.0e6, n1 in 0.0f64..1.0e6, delta in 1.0f64..1.0e6) {
        // exigence: BRIEF-PERF-10
        let n2 = n1 + delta;
        prop_assert!(ecart_relatif(r, n1, PP) < ecart_relatif(r, n2, PP));
        prop_assert!(ecart_relatif(r, n1, PG) > ecart_relatif(r, n2, PG));
    }
}

// ------------------------------------------------------------------ détection de recul

#[test]
fn recul_exactement_5() -> Res {
    // exigence: BRIEF-PERF-10
    // 5,0 % passe, dans les deux sens de mesure.
    let reculs = detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 105.0), 0.05)?;
    assert!(
        reculs.is_empty(),
        "105 contre 100 (plus petit meilleur) : {reculs:?}"
    );
    let reculs = detecter_reculs(&un_seul(PG, 100.0), &un_seul(PG, 95.0), 0.05)?;
    assert!(
        reculs.is_empty(),
        "95 contre 100 (plus grand meilleur) : {reculs:?}"
    );
    // Autres valeurs à exactement 5 %, calculées à la main : 4/80 et 10/200.
    let reculs = detecter_reculs(&un_seul(PP, 80.0), &un_seul(PP, 84.0), 0.05)?;
    assert!(reculs.is_empty(), "84 contre 80 : {reculs:?}");
    let reculs = detecter_reculs(&un_seul(PG, 200.0), &un_seul(PG, 190.0), 0.05)?;
    assert!(
        reculs.is_empty(),
        "190 contre 200 (plus grand meilleur) : {reculs:?}"
    );
    Ok(())
}

#[test]
fn recul_au_dela_de_5() -> Res {
    // exigence: BRIEF-PERF-10
    let reculs = detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 105.01), 0.05)?;
    assert_eq!(reculs.len(), 1, "{reculs:?}");
    assert_eq!(reculs[0].mesure, "m1");
    assert_eq!(reculs[0].reference, 100.0);
    assert_eq!(reculs[0].nouvelle, Some(105.01));
    let ecart = reculs[0].ecart_relatif.ok_or("écart relatif absent")?;
    assert!((ecart - 0.0501).abs() < 1e-9, "écart {ecart}");

    // Sens « plus grand meilleur » : 94,99 contre 100 est un recul de 5,01 %.
    let reculs = detecter_reculs(&un_seul(PG, 100.0), &un_seul(PG, 94.99), 0.05)?;
    assert_eq!(reculs.len(), 1, "{reculs:?}");
    assert_eq!(reculs[0].nouvelle, Some(94.99));
    let ecart = reculs[0].ecart_relatif.ok_or("écart relatif absent")?;
    assert!((ecart - 0.0501).abs() < 1e-9, "écart {ecart}");

    // Autre référence : 10,02 / 200 = 5,01 %.
    let reculs = detecter_reculs(&un_seul(PP, 200.0), &un_seul(PP, 210.02), 0.05)?;
    assert_eq!(reculs.len(), 1, "{reculs:?}");
    Ok(())
}

#[test]
fn recul_seuil_parametre() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 110.0), 0.10)?.is_empty());
    assert_eq!(
        detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 110.01), 0.10)?.len(),
        1
    );
    assert_eq!(
        detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 100.5), 0.0)?.len(),
        1
    );
    assert!(detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 100.0), 0.0)?.is_empty());
    Ok(())
}

#[test]
fn recul_mediane_pas_moyenne() -> Res {
    // exigence: BRIEF-PERF-10
    // Médiane 100 des deux côtés ; la moyenne de la nouvelle campagne serait 400.
    let reference = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[100.0, 100.0, 100.0])],
    );
    let nouveau = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[100.0, 100.0, 1000.0])],
    );
    assert!(detecter_reculs(&reference, &nouveau, 0.05)?.is_empty());

    // Médiane 100 contre 100 ; la moyenne de la référence serait 67, celle de la nouvelle 100.
    let reference = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[1.0, 100.0, 100.0])],
    );
    let nouveau = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[100.0, 100.0, 100.0])],
    );
    assert!(detecter_reculs(&reference, &nouveau, 0.05)?.is_empty());

    // Échantillons non triés : médiane de [300, 200, 100] = 200, ni le premier ni le dernier.
    let reference = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[200.0, 200.0, 200.0])],
    );
    let nouveau = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[300.0, 200.0, 100.0])],
    );
    assert!(detecter_reculs(&reference, &nouveau, 0.05)?.is_empty());

    // Médiane de [300, 230, 100] = 230 contre 200 : recul de 15 %.
    let reference = resultats(Profil::Petit, "m", vec![mesure("m1", PP, &[200.0])]);
    let nouveau = resultats(
        Profil::Petit,
        "m",
        vec![mesure("m1", PP, &[300.0, 230.0, 100.0])],
    );
    let reculs = detecter_reculs(&reference, &nouveau, 0.05)?;
    assert_eq!(reculs.len(), 1, "{reculs:?}");
    assert_eq!(reculs[0].reference, 200.0);
    assert_eq!(reculs[0].nouvelle, Some(230.0));
    let ecart = reculs[0].ecart_relatif.ok_or("écart relatif absent")?;
    assert!((ecart - 0.15).abs() < 1e-9, "écart {ecart}");
    Ok(())
}

#[test]
fn amelioration() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 50.0), 0.05)?.is_empty());
    assert!(detecter_reculs(&un_seul(PG, 100.0), &un_seul(PG, 150.0), 0.05)?.is_empty());
    assert!(detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, 100.0), 0.05)?.is_empty());
    Ok(())
}

#[test]
fn plusieurs_mesures_seules_les_reculs_sont_listes() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = resultats(
        Profil::Gros,
        "m",
        vec![
            mesure("a", PP, &[100.0]),
            mesure("b", PP, &[100.0]),
            mesure("c", PG, &[100.0]),
            mesure("d", PG, &[100.0]),
        ],
    );
    let nouveau = resultats(
        Profil::Gros,
        "m",
        vec![
            mesure("a", PP, &[120.0]), // recul (20 %)
            mesure("b", PP, &[105.0]), // 5 % exactement : pas un recul
            mesure("c", PG, &[80.0]),  // recul (20 %)
            mesure("d", PG, &[500.0]), // amélioration
        ],
    );
    let reculs = detecter_reculs(&reference, &nouveau, 0.05)?;
    let mut noms: Vec<&str> = reculs.iter().map(|r| r.mesure.as_str()).collect();
    noms.sort_unstable();
    assert_eq!(noms, vec!["a", "c"], "{reculs:?}");
    Ok(())
}

#[test]
fn mesure_disparue() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = resultats(
        Profil::Petit,
        "m",
        vec![
            mesure("presente", PP, &[10.0]),
            mesure("disparue", PP, &[4.0, 6.0, 5.0]),
        ],
    );
    let nouveau = resultats(Profil::Petit, "m", vec![mesure("presente", PP, &[10.0])]);
    let reculs = detecter_reculs(&reference, &nouveau, 0.05)?;
    assert_eq!(
        reculs,
        vec![nos_testkit::bench::Recul {
            mesure: "disparue".to_string(),
            reference: 5.0,
            nouvelle: None,
            ecart_relatif: None,
        }]
    );
    Ok(())
}

#[test]
fn mesure_nouvelle() -> Res {
    // exigence: BRIEF-PERF-10
    let reference = resultats(Profil::Petit, "m", vec![mesure("ancienne", PP, &[10.0])]);
    let nouveau = resultats(
        Profil::Petit,
        "m",
        vec![
            mesure("ancienne", PP, &[10.0]),
            mesure("nouvelle", PP, &[9999.0]),
        ],
    );
    assert!(detecter_reculs(&reference, &nouveau, 0.05)?.is_empty());
    Ok(())
}

#[test]
fn recul_reference_zero() -> Res {
    // exigence: BRIEF-PERF-10
    // Objectifs « zéro » du brief (équipements non concernés touchés, coupures) : toute valeur
    // au-dessus de 0 est un recul, 0 contre 0 n'en est pas un.
    assert!(detecter_reculs(&un_seul(PP, 0.0), &un_seul(PP, 0.0), 0.05)?.is_empty());
    assert!(detecter_reculs(&un_seul(PG, 0.0), &un_seul(PG, 0.0), 0.05)?.is_empty());
    let reculs = detecter_reculs(&un_seul(PP, 0.0), &un_seul(PP, 1.0), 0.05)?;
    assert_eq!(reculs.len(), 1, "{reculs:?}");
    assert_eq!(reculs[0].reference, 0.0);
    assert_eq!(reculs[0].nouvelle, Some(1.0));
    assert_eq!(reculs[0].ecart_relatif, Some(f64::INFINITY));
    Ok(())
}

#[test]
fn recul_nan_jamais() -> Res {
    // exigence: BRIEF-PERF-10
    assert!(detecter_reculs(&un_seul(PP, 100.0), &un_seul(PP, f64::NAN), 0.05)?.is_empty());
    Ok(())
}

#[test]
fn reference_incompatible() {
    // exigence: BRIEF-PERF-10
    let reference = resultats(Profil::Petit, "machine-a", vec![mesure("m1", PP, &[1.0])]);

    let autre_machine = resultats(Profil::Petit, "machine-b", vec![mesure("m1", PP, &[1.0])]);
    assert!(matches!(
        detecter_reculs(&reference, &autre_machine, 0.05),
        Err(ErreurBench::ReferenceIncompatible { .. })
    ));

    let autre_profil = resultats(Profil::Gros, "machine-a", vec![mesure("m1", PP, &[1.0])]);
    assert!(matches!(
        detecter_reculs(&reference, &autre_profil, 0.05),
        Err(ErreurBench::ReferenceIncompatible { .. })
    ));

    // Le commit est informatif : il ne rend pas la référence incompatible.
    let mut autre_commit = reference.clone();
    autre_commit.commit = "autre-commit".to_string();
    assert_eq!(detecter_reculs(&reference, &autre_commit, 0.05), Ok(vec![]));
}

// ------------------------------------------------------------------ format des résultats

#[test]
fn resultats_aller_retour() -> Res {
    // exigence: BRIEF-SIG-5
    let dossier = dossier_temp("aller_retour")?;
    let original = ResultatsMesures {
        profil: Profil::Gros,
        machine: "banc-1".to_string(),
        commit: "0123abc".to_string(),
        mesures: vec![
            Mesure {
                id: "alpha".into(),
                unite: "ms".into(),
                sens: PP,
                echantillons: vec![0.1 + 0.2, 12.5, 1234567.891],
            },
            Mesure {
                id: "beta".into(),
                unite: "ratio".into(),
                sens: PG,
                echantillons: vec![5.0],
            },
            Mesure {
                id: "gamma".into(),
                unite: "octets".into(),
                sens: PP,
                echantillons: vec![],
            },
        ],
    };
    let premier = dossier.join("premier.yaml");
    let second = dossier.join("second.yaml");
    original.ecrire(&premier)?;
    assert_eq!(ResultatsMesures::charger(&premier)?, original);

    original.ecrire(&second)?;
    assert_eq!(
        std::fs::read(&premier)?,
        std::fs::read(&second)?,
        "deux écritures du même contenu"
    );

    // Récriture du fichier relu : mêmes octets.
    let relu = ResultatsMesures::charger(&premier)?;
    let troisieme = dossier.join("troisieme.yaml");
    relu.ecrire(&troisieme)?;
    assert_eq!(std::fs::read(&premier)?, std::fs::read(&troisieme)?);
    Ok(())
}

#[test]
fn resultats_cles_yaml() -> Res {
    // exigence: BRIEF-SIG-5
    let dossier = dossier_temp("cles_yaml")?;
    let fichier = dossier.join("r.yaml");
    resultats(
        Profil::Petit,
        "banc-1",
        vec![mesure("alpha", PP, &[1.0, 2.0]), mesure("beta", PG, &[3.0])],
    )
    .ecrire(&fichier)?;
    let texte = std::fs::read_to_string(&fichier)?;
    for attendu in [
        "profil: petit",
        "machine: banc-1",
        "commit: commit-test",
        "mesures:",
        "id: alpha",
        "unite: ms",
        "sens: plus_petit_meilleur",
        "sens: plus_grand_meilleur",
        "echantillons:",
    ] {
        assert!(
            texte.contains(attendu),
            "« {attendu} » absent de :\n{texte}"
        );
    }

    let fichier_gros = dossier.join("gros.yaml");
    resultats(Profil::Gros, "banc-1", vec![]).ecrire(&fichier_gros)?;
    assert!(std::fs::read_to_string(&fichier_gros)?.contains("profil: gros"));
    Ok(())
}

#[test]
fn resultats_mesures_triees_par_id() -> Res {
    // exigence: BRIEF-SIG-5
    let dossier = dossier_temp("tri_id")?;
    let fichier = dossier.join("r.yaml");
    let desordre = resultats(
        Profil::Petit,
        "m",
        vec![
            mesure("zeta", PP, &[1.0]),
            mesure("alpha", PP, &[2.0]),
            mesure("milieu", PG, &[3.0]),
        ],
    );
    desordre.ecrire(&fichier)?;
    let texte = std::fs::read_to_string(&fichier)?;
    let positions: Vec<usize> = ["id: alpha", "id: milieu", "id: zeta"]
        .iter()
        .map(|cle| texte.find(cle).ok_or(format!("« {cle} » absent")))
        .collect::<Result<_, _>>()?;
    assert!(
        positions[0] < positions[1] && positions[1] < positions[2],
        "ordre dans le fichier :\n{texte}"
    );

    let relu = ResultatsMesures::charger(&fichier)?;
    let ids: Vec<&str> = relu.mesures.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, vec!["alpha", "milieu", "zeta"]);

    // Le même contenu dans un autre ordre donne le même fichier.
    let autre = resultats(
        Profil::Petit,
        "m",
        vec![
            mesure("milieu", PG, &[3.0]),
            mesure("zeta", PP, &[1.0]),
            mesure("alpha", PP, &[2.0]),
        ],
    );
    let fichier_autre = dossier.join("autre.yaml");
    autre.ecrire(&fichier_autre)?;
    assert_eq!(std::fs::read(&fichier)?, std::fs::read(&fichier_autre)?);
    Ok(())
}

#[test]
fn resultats_erreurs() -> Res {
    // exigence: BRIEF-SIG-5
    let dossier = dossier_temp("erreurs_resultats")?;

    let mauvais = dossier.join("mauvais.yaml");
    ecrire_texte(&mauvais, "profil: [petit\nmachine: x: y\n")?;
    assert!(matches!(
        ResultatsMesures::charger(&mauvais),
        Err(ErreurBench::Yaml { .. })
    ));

    let profil_inconnu = dossier.join("profil_inconnu.yaml");
    ecrire_texte(
        &profil_inconnu,
        "profil: moyen\nmachine: m\ncommit: c\nmesures: []\n",
    )?;
    assert!(matches!(
        ResultatsMesures::charger(&profil_inconnu),
        Err(ErreurBench::Yaml { .. })
    ));

    // Écrire dans un dossier au lieu d'un fichier est impossible.
    let r = resultats(Profil::Petit, "m", vec![]);
    assert!(matches!(
        r.ecrire(&dossier),
        Err(ErreurBench::Ecriture { .. })
    ));
    Ok(())
}

// ------------------------------------------------------------------ scénarios

#[test]
fn scenario_petit_livre() -> Res {
    // exigence: BRIEF-PERF-11
    let scenario = ScenarioMesures::charger(
        &racine_depot()
            .join("bench")
            .join("scenarios")
            .join("petit.yaml"),
    )?;
    let cherche = |id: &str| -> Result<&DefinitionMesure, String> {
        scenario
            .mesures
            .iter()
            .find(|d| d.id == id)
            .ok_or(format!("mesure {id} absente"))
    };

    let demarrage = cherche("sim_demarrage_flotte_1000")?;
    assert_eq!(demarrage.type_mesure, "demarrage_flotte");
    assert_eq!(demarrage.parametres.get("nombre"), Some(&1000));
    assert_eq!(demarrage.parametres.get("lignes"), Some(&200));

    let memoire = cherche("sim_memoire_flotte_1000")?;
    assert_eq!(memoire.type_mesure, "memoire_flotte");
    assert_eq!(memoire.parametres.get("nombre"), Some(&1000));
    assert!(memoire.parametres.contains_key("lignes"));

    let get_config = cherche("sim_traitement_get_config_10000_lignes")?;
    assert_eq!(get_config.type_mesure, "traitement_get_config");
    assert_eq!(get_config.parametres.get("lignes"), Some(&10000));

    let edit_config = cherche("sim_traitement_edit_config")?;
    assert_eq!(edit_config.type_mesure, "traitement_edit_config");
    assert!(edit_config.parametres.contains_key("lignes"));

    for id in [
        "sim_demarrage_flotte_1000",
        "sim_memoire_flotte_1000",
        "sim_traitement_get_config_10000_lignes",
        "sim_traitement_edit_config",
    ] {
        assert!(
            cherche(id)?.repetitions >= 5,
            "{id} : au moins 5 répétitions"
        );
    }

    // Les identifiants de mesure sont uniques (clé de la détection de recul).
    let mut ids: Vec<&str> = scenario.mesures.iter().map(|d| d.id.as_str()).collect();
    ids.sort_unstable();
    let avant = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), avant, "identifiants de mesure uniques");
    Ok(())
}

#[test]
fn scenario_charge_depuis_un_fichier_temporaire() -> Res {
    // exigence: BRIEF-PERF-11
    let dossier = dossier_temp("scenario_temporaire")?;
    let fichier = dossier.join("scenario.yaml");
    ecrire_texte(&fichier, SCENARIO_REDUIT)?;
    let scenario = ScenarioMesures::charger(&fichier)?;
    let mut parametres_demarrage = BTreeMap::new();
    parametres_demarrage.insert("nombre".to_string(), 10);
    parametres_demarrage.insert("lignes".to_string(), 50);
    let mut parametres_get = BTreeMap::new();
    parametres_get.insert("lignes".to_string(), 100);
    assert_eq!(
        scenario,
        ScenarioMesures {
            mesures: vec![
                DefinitionMesure {
                    id: "m_demarrage".into(),
                    type_mesure: "demarrage_flotte".into(),
                    parametres: parametres_demarrage,
                    repetitions: 3,
                },
                DefinitionMesure {
                    id: "m_get".into(),
                    type_mesure: "traitement_get_config".into(),
                    parametres: parametres_get,
                    repetitions: 3,
                },
            ]
        }
    );

    let invalide = dossier.join("invalide.yaml");
    ecrire_texte(&invalide, "mesures: [ {id: a, type: [\n")?;
    assert!(matches!(
        ScenarioMesures::charger(&invalide),
        Err(ErreurBench::Yaml { .. })
    ));
    Ok(())
}

#[tokio::test]
async fn scenario_type_inconnu() {
    // exigence: BRIEF-PERF-11
    let scenario = ScenarioMesures {
        mesures: vec![
            DefinitionMesure {
                id: "m_connue".into(),
                type_mesure: "traitement_get_config".into(),
                parametres: BTreeMap::from([("lignes".to_string(), 10)]),
                repetitions: 1,
            },
            DefinitionMesure {
                id: "m_frob".into(),
                type_mesure: "frob".into(),
                parametres: BTreeMap::new(),
                repetitions: 3,
            },
        ],
    };
    let resultat = executer_mesures(&scenario, Profil::Petit).await;
    match resultat {
        Err(ErreurBench::Execution { mesure, .. }) => assert_eq!(mesure, "m_frob"),
        autre => panic!("ErreurBench::Execution attendue, obtenu {autre:?}"),
    }
}

#[tokio::test]
async fn executer_petit_reduit() -> Res {
    // exigence: BRIEF-PERF-11
    let dossier = dossier_temp("executer_reduit")?;
    let fichier = dossier.join("scenario.yaml");
    ecrire_texte(&fichier, SCENARIO_REDUIT)?;
    let scenario = ScenarioMesures::charger(&fichier)?;
    let resultats = tokio::time::timeout(
        Duration::from_secs(30),
        executer_mesures(&scenario, Profil::Petit),
    )
    .await
    .map_err(|_| "plus de 30 s")??;
    assert_eq!(resultats.profil, Profil::Petit);
    assert_eq!(resultats.mesures.len(), 2);
    for id in ["m_demarrage", "m_get"] {
        let m = resultats
            .mesures
            .iter()
            .find(|m| m.id == id)
            .ok_or(format!("mesure {id} absente"))?;
        assert_eq!(
            m.echantillons.len(),
            3,
            "{id} : un échantillon par répétition"
        );
        assert!(
            m.echantillons.iter().all(|v| v.is_finite() && *v > 0.0),
            "{id} : {:?}",
            m.echantillons
        );
        assert!(!m.unite.is_empty(), "{id} : unité renseignée");
        assert!(m.mediane().is_some_and(|v| v > 0.0));
    }
    Ok(())
}

#[tokio::test]
async fn executer_memoire_et_edition_reduits() -> Res {
    // exigence: BRIEF-PERF-11
    let dossier = dossier_temp("executer_autres_types")?;
    let fichier = dossier.join("scenario.yaml");
    ecrire_texte(
        &fichier,
        "mesures:\n  - id: m_memoire\n    type: memoire_flotte\n    parametres:\n      nombre: 5\n      lignes: 20\n    repetitions: 3\n  - id: m_edit\n    type: traitement_edit_config\n    parametres:\n      lignes: 50\n    repetitions: 3\n",
    )?;
    let scenario = ScenarioMesures::charger(&fichier)?;
    let resultats = tokio::time::timeout(
        Duration::from_secs(30),
        executer_mesures(&scenario, Profil::Gros),
    )
    .await
    .map_err(|_| "plus de 30 s")??;
    assert_eq!(resultats.profil, Profil::Gros);
    assert_eq!(resultats.mesures.len(), 2);
    for id in ["m_memoire", "m_edit"] {
        let m = resultats
            .mesures
            .iter()
            .find(|m| m.id == id)
            .ok_or(format!("mesure {id} absente"))?;
        assert_eq!(m.echantillons.len(), 3, "{id}");
        assert!(
            m.echantillons.iter().all(|v| v.is_finite() && *v >= 0.0),
            "{id} : {:?}",
            m.echantillons
        );
        if id == "m_edit" {
            assert!(
                m.echantillons.iter().all(|v| *v > 0.0),
                "{id} : durée strictement positive : {:?}",
                m.echantillons
            );
        }
        assert!(!m.unite.is_empty(), "{id} : unité renseignée");
    }
    Ok(())
}

// ------------------------------------------------------------------ état des objectifs

#[test]
fn etat_objectifs_atteint_non_atteint_non_mesure() {
    // exigence: BRIEF-SIG-5
    let objectifs = vec![
        objectif("BRIEF-PERF-1", "m_ok", 10.0, PP),
        objectif("BRIEF-PERF-2", "m_ko", 10.0, PP),
        objectif("BRIEF-PERF-3", "m_absente", 10.0, PP),
        objectif("BRIEF-PERF-4", "m_egal_pp", 10.0, PP),
        objectif("BRIEF-PERF-9", "m_egal_pg", 5.0, PG),
        objectif("BRIEF-PERF-9", "m_sous_pg", 5.0, PG),
        objectif("BRIEF-PERF-5", "m_vide", 10.0, PP),
    ];
    let r = resultats(
        Profil::Petit,
        "m",
        vec![
            mesure("m_ok", PP, &[8.0, 9.0, 100.0]), // médiane 9 ; la moyenne (39) dépasserait le seuil
            mesure("m_ko", PP, &[11.0, 12.0, 13.0]), // médiane 12
            mesure("m_egal_pp", PP, &[10.0]),       // égalité comprise
            mesure("m_egal_pg", PG, &[5.0, 5.0, 5.0]), // égalité comprise
            mesure("m_sous_pg", PG, &[4.99]),       // sous le seuil
            mesure("m_vide", PP, &[]),              // aucun échantillon
            mesure("hors_objectif", PP, &[1.0]),
        ],
    );
    let attendu = vec![
        ("m_ok".to_string(), EtatObjectif::Atteint { valeur: 9.0 }),
        (
            "m_ko".to_string(),
            EtatObjectif::NonAtteint { valeur: 12.0 },
        ),
        ("m_absente".to_string(), EtatObjectif::NonMesure),
        (
            "m_egal_pp".to_string(),
            EtatObjectif::Atteint { valeur: 10.0 },
        ),
        (
            "m_egal_pg".to_string(),
            EtatObjectif::Atteint { valeur: 5.0 },
        ),
        (
            "m_sous_pg".to_string(),
            EtatObjectif::NonAtteint { valeur: 4.99 },
        ),
        ("m_vide".to_string(), EtatObjectif::NonMesure),
    ];
    assert_eq!(etat_objectifs(&r, &objectifs), attendu);
}

#[test]
fn etat_objectifs_seuils_du_brief() -> Res {
    // exigence: BRIEF-PERF-6, BRIEF-PERF-9
    let objectifs = charger_objectifs(&fichier_objectifs_livre())?;

    // Rien de mesuré : les 13 objectifs, dans l'ordre du fichier, désignés par leur mesure.
    let vide = resultats(Profil::Gros, "m", vec![]);
    let etats = etat_objectifs(&vide, &objectifs);
    assert_eq!(etats.len(), 13);
    for (objectif, (nom, etat)) in objectifs.iter().zip(&etats) {
        assert_eq!(nom, &objectif.mesure);
        assert_eq!(etat, &EtatObjectif::NonMesure);
    }

    // Seuils exacts du brief : 30 s pour le démarrage, ratio 5 pour les écarts.
    let r = resultats(
        Profil::Gros,
        "m",
        vec![
            mesure("demarrage_10000", PP, &[30.0]),
            mesure("nso_ratio_ecarts", PG, &[4.99]),
            mesure("nso_ratio_modif_service", PG, &[5.0]),
            mesure(
                "service_modif_equipements_non_concernes_touches",
                PP,
                &[1.0],
            ),
        ],
    );
    let etats: BTreeMap<String, EtatObjectif> =
        etat_objectifs(&r, &objectifs).into_iter().collect();
    assert_eq!(
        etats["demarrage_10000"],
        EtatObjectif::Atteint { valeur: 30.0 }
    );
    assert_eq!(
        etats["nso_ratio_ecarts"],
        EtatObjectif::NonAtteint { valeur: 4.99 }
    );
    assert_eq!(
        etats["nso_ratio_modif_service"],
        EtatObjectif::Atteint { valeur: 5.0 }
    );
    assert_eq!(
        etats["service_modif_equipements_non_concernes_touches"],
        EtatObjectif::NonAtteint { valeur: 1.0 }
    );
    assert_eq!(etats["synchro_1000x50000_lignes"], EtatObjectif::NonMesure);
    Ok(())
}

// ------------------------------------------------------------------ binaire nos-bench

/// Prépare un dossier de travail avec le scénario réduit ; rend (dossier, chemin du scénario).
fn preparer(nom: &str) -> Result<(PathBuf, PathBuf), Box<dyn Error>> {
    let dossier = dossier_temp(nom)?;
    let scenario = dossier.join("scenario.yaml");
    ecrire_texte(&scenario, SCENARIO_REDUIT)?;
    Ok((dossier, scenario))
}

#[test]
fn binaire_sans_reference() -> Res {
    // exigence: BRIEF-PERF-11
    let (dossier, scenario) = preparer("bin_sans_reference")?;
    let sortie_fichier = dossier.join("sortie.yaml");
    let sortie = lancer(
        &[
            args(&["--petit", "--scenarios"]),
            vec![texte_chemin(&scenario)?],
            args(&["--sortie"]),
            vec![texte_chemin(&sortie_fichier)?],
            args(&["--machine", "machine-test", "--commit", "abc123"]),
        ]
        .concat(),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);
    assert!(
        sortie.texte.to_lowercase().contains("aucune référence"),
        "{}",
        sortie.texte
    );
    let ecrits = ResultatsMesures::charger(&sortie_fichier)?;
    assert_eq!(ecrits.profil, Profil::Petit);
    assert_eq!(ecrits.machine, "machine-test");
    assert_eq!(ecrits.commit, "abc123");
    let mut ids: Vec<&str> = ecrits.mesures.iter().map(|m| m.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["m_demarrage", "m_get"]);
    assert!(ecrits.mesures.iter().all(|m| m.echantillons.len() == 3));
    Ok(())
}

#[test]
fn binaire_machine_par_defaut_et_option() -> Res {
    // exigence: BRIEF-PERF-11
    let (dossier, scenario) = preparer("bin_machine")?;
    let sc = texte_chemin(&scenario)?;

    // Sans `--machine` : la variable NOS_BENCH_MACHINE.
    let depuis_env = dossier.join("env.yaml");
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &texte_chemin(&depuis_env)?,
        ]),
        &dossier,
        Some("machine-env"),
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);
    assert_eq!(
        ResultatsMesures::charger(&depuis_env)?.machine,
        "machine-env"
    );

    // `--machine` l'emporte sur la variable.
    let depuis_option = dossier.join("option.yaml");
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &texte_chemin(&depuis_option)?,
            "--machine",
            "machine-option",
        ]),
        &dossier,
        Some("machine-env"),
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);
    assert_eq!(
        ResultatsMesures::charger(&depuis_option)?.machine,
        "machine-option"
    );
    Ok(())
}

#[test]
fn binaire_sortie_par_defaut() -> Res {
    // exigence: BRIEF-PERF-11
    let (dossier, scenario) = preparer("bin_sortie_defaut")?;
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&scenario)?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);
    let attendu = dossier
        .join("bench")
        .join("resultats")
        .join("local")
        .join("petit.yaml");
    assert_eq!(ResultatsMesures::charger(&attendu)?.profil, Profil::Petit);
    Ok(())
}

#[test]
fn binaire_sans_recul_avec_reference() -> Res {
    // exigence: BRIEF-PERF-10
    let (dossier, scenario) = preparer("bin_sans_recul")?;
    // Référence 1 000 000 de fois plus grande : la nouvelle campagne est une amélioration.
    let reference = dossier.join("reference.yaml");
    ecrire_reference(
        &reference,
        "petit",
        "m",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&scenario)?,
            "--sortie",
            &texte_chemin(&dossier.join("sortie.yaml"))?,
            "--reference",
            &texte_chemin(&reference)?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);
    assert!(dossier.join("sortie.yaml").is_file());
    Ok(())
}

#[test]
fn binaire_recul() -> Res {
    // exigence: BRIEF-PERF-10
    let (dossier, scenario) = preparer("bin_recul")?;
    let sc = texte_chemin(&scenario)?;

    // Première campagne, sans référence.
    let premier = dossier.join("premier.yaml");
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &texte_chemin(&premier)?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 0, "{}", sortie.texte);

    // Référence fabriquée : médianes 10 fois meilleures (plus petites si « plus petit meilleur »).
    let mut reference = ResultatsMesures::charger(&premier)?;
    for m in &mut reference.mesures {
        let facteur = if m.sens == PP { 0.1 } else { 10.0 };
        for v in &mut m.echantillons {
            *v *= facteur;
        }
    }
    let fichier_reference = dossier.join("reference.yaml");
    reference.ecrire(&fichier_reference)?;

    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &texte_chemin(&dossier.join("second.yaml"))?,
            "--reference",
            &texte_chemin(&fichier_reference)?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 1, "{}", sortie.texte);
    assert!(sortie.texte.contains("m_demarrage"), "{}", sortie.texte);
    assert!(sortie.texte.contains("m_get"), "{}", sortie.texte);
    Ok(())
}

#[test]
fn binaire_reference_par_defaut_plus_grand_numero() -> Res {
    // exigence: BRIEF-PERF-10
    let (dossier, scenario) = preparer("bin_reference_defaut")?;
    let jalons = dossier.join("bench").join("resultats");
    // j2 et j9 : références sans recul possible ; j10 : référence que rien ne peut battre.
    // Seul le plus grand numéro (10, et non « j9 » par ordre alphabétique) donne un recul.
    for (nom, valeur) in [("j2", 1.0e9), ("j9", 1.0e9), ("j10", 1.0e-9)] {
        std::fs::create_dir_all(jalons.join(nom))?;
        ecrire_reference(
            &jalons.join(nom).join("petit.yaml"),
            "petit",
            "m",
            &[("m_demarrage", valeur), ("m_get", valeur)],
        )?;
    }
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&scenario)?,
            "--sortie",
            &texte_chemin(&dossier.join("s.yaml"))?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 1, "{}", sortie.texte);
    Ok(())
}

#[test]
fn binaire_incompatible() -> Res {
    // exigence: BRIEF-PERF-10
    let (dossier, scenario) = preparer("bin_incompatible")?;
    let sc = texte_chemin(&scenario)?;
    let sortie_fichier = texte_chemin(&dossier.join("sortie.yaml"))?;

    // Autre machine.
    let autre_machine = dossier.join("autre_machine.yaml");
    ecrire_reference(
        &autre_machine,
        "petit",
        "machine-reference",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &sortie_fichier,
            "--reference",
            &texte_chemin(&autre_machine)?,
            "--machine",
            "machine-courante",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 3, "{}", sortie.texte);

    // Autre profil, même machine.
    let autre_profil = dossier.join("autre_profil.yaml");
    ecrire_reference(
        &autre_profil,
        "gros",
        "m",
        &[("m_demarrage", 1.0e9), ("m_get", 1.0e9)],
    )?;
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &sc,
            "--sortie",
            &sortie_fichier,
            "--reference",
            &texte_chemin(&autre_profil)?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 3, "{}", sortie.texte);
    Ok(())
}

#[test]
fn binaire_usage() -> Res {
    // exigence: BRIEF-PERF-11
    let dossier = dossier_temp("bin_usage")?;
    // Ni `--petit` ni `--gros` : erreur d'usage (code 2) dont le message rappelle les deux profils.
    let sortie = lancer(&[], &dossier, None)?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(
        sortie.texte.contains("--petit") && sortie.texte.contains("--gros"),
        "{}",
        sortie.texte
    );

    let sortie = lancer(&args(&["--machine", "m"]), &dossier, None)?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(
        sortie.texte.contains("--petit") && sortie.texte.contains("--gros"),
        "{}",
        sortie.texte
    );
    Ok(())
}

#[test]
fn binaire_usage_option_inconnue_ou_sans_valeur() -> Res {
    // exigence: BRIEF-PERF-11
    let (dossier, scenario) = preparer("bin_usage_option")?;
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&scenario)?,
            "--bogus",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(sortie.texte.contains("--bogus"), "{}", sortie.texte);
    assert!(
        !dossier.join("bench").exists(),
        "rien ne doit être écrit après une erreur d'usage"
    );

    let sortie = lancer(&args(&["--petit", "--scenarios"]), &dossier, None)?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(sortie.texte.contains("--scenarios"), "{}", sortie.texte);
    Ok(())
}

#[test]
fn binaire_fichiers_absents() -> Res {
    // exigence: BRIEF-PERF-11
    let (dossier, scenario) = preparer("bin_fichiers_absents")?;

    // Scénario absent : erreur d'exécution (code 2) qui nomme le fichier.
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&dossier.join("scenario_absent.yaml"))?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(
        sortie.texte.contains("scenario_absent.yaml"),
        "{}",
        sortie.texte
    );

    // Référence absente : erreur (code 2), pas « aucune référence » ni référence incompatible.
    let sortie = lancer(
        &args(&[
            "--petit",
            "--scenarios",
            &texte_chemin(&scenario)?,
            "--sortie",
            &texte_chemin(&dossier.join("sortie.yaml"))?,
            "--reference",
            &texte_chemin(&dossier.join("reference_absente.yaml"))?,
            "--machine",
            "m",
        ]),
        &dossier,
        None,
    )?;
    assert_eq!(sortie.code, 2, "{}", sortie.texte);
    assert!(
        sortie.texte.contains("reference_absente.yaml"),
        "{}",
        sortie.texte
    );
    Ok(())
}
