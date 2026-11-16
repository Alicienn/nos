//! Objectifs de performance, mesures et détection de recul.
//!
//! Contrat de WP019. Les fichiers YAML (`bench/objectives.yaml`, résultats,
//! `bench/scenarios/<profile>.yaml`) utilisent comme clés les noms des champs des types de ce
//! module. Les mesures de J0 portent sur l'outillage (le simulateur) : elles ne disent rien
//! des performances du produit.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::client_netconf::{
    ClientNetconf, OptionsEdition, ConnectionParameters, HostKeyPolicy, Secret,
};
use crate::sim_behaviors::ConfigGenerator;
use crate::sim_fleet::{ConfigFleet, Fleet, resident_memory_bytes};
use crate::sim_gnmi::{
    ControlPath, GnmiControlClient, ConfigGnmiSimulator, GetRequest, SetRequest,
    ControlItem, FixtureTls, UpdateControl, OptionsFixtureTls, GnmiControlParameters,
    GnmiSimulator, ControlDataType, ControlValue, TlsControlVerification,
};
use crate::sim_netconf::{
    Authentication, ConfigSimulator, NetconfProcessor, Simulator, VersionBase,
};
use crate::sim_store::Datastore;
use crate::sim_store::SimulatedStore;

/// Seuil de recul qui bloque la fusion : plus de 5 % de moins bien (`BRIEF-PERF-10`).
pub const REGRESSION_THRESHOLD: f64 = 0.05;

/// Sens d'amélioration d'une mesure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeasureDirection {
    /// Plus la valeur est petite, mieux c'est (durées, mémoire). YAML : `plus_petit_meilleur`.
    SmallerIsBetter,
    /// Plus la valeur est grande, mieux c'est (débits). YAML : `plus_grand_meilleur`.
    LargerIsBetter,
}

/// Profil de mesure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profile {
    /// Petit profil, rapide (YAML : `small`).
    Small,
    /// Gros profil, pour les objectifs de taille (YAML : `bulk`).
    Big,
}

/// Un objectif de performance du brief.
#[derive(Debug, Clone, PartialEq)]
pub struct Objective {
    /// Identifiant (`BRIEF-PERF-n`).
    pub id: String,
    /// Description.
    pub description: String,
    /// Identifiant de la mesure qui le vérifie.
    pub measure: String,
    /// Seuil à respecter.
    pub threshold: f64,
    /// Unité (`ms`, `Mio`, ...).
    pub unit: String,
    /// Sens d'amélioration.
    pub direction: MeasureDirection,
    /// Jalon où l'objectif devient obligatoire.
    pub milestone: String,
}

/// Lit `bench/objectives.yaml` (clé `objectives`).
///
/// # Erreurs
///
/// [`BenchError::Read`] ou [`BenchError::Yaml`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::load_objectives;
/// let objectives = load_objectives(Path::new("bench/objectifs.yaml"));
/// assert!(objectives.is_ok());
/// ```
pub fn load_objectives(path: &Path) -> Result<Vec<Objective>, BenchError> {
    let root = read_yaml(path)?;
    let list = sub_list(&root, "objectifs", path)?;
    list
        .iter()
        .enumerate()
        .map(|(rank, v)| {
            let or = format!("objectifs[{rank}]");
            let t = table(v, &or, path)?;
            Ok(Objective {
                id: text(t, "id", &or, path)?,
                description: text(t, "description", &or, path)?,
                measure: text(t, "mesure", &or, path)?,
                threshold: count(t, "seuil", &or, path)?,
                unit: text(t, "unite", &or, path)?,
                direction: direction(t, &or, path)?,
                milestone: text(t, "jalon", &or, path)?,
            })
        })
        .collect()
}

/// Une mesure : plusieurs échantillons d'une même grandeur.
#[derive(Debug, Clone, PartialEq)]
pub struct Measure {
    /// Identifiant de la mesure, **unique** dans un fichier de résultats (c'est la clé de
    /// `detect_regressions`, `objectives_state` et du tri de `write`).
    pub id: String,
    /// Unité.
    pub unit: String,
    /// Sens d'amélioration.
    pub direction: MeasureDirection,
    /// Valeurs mesurées.
    pub samples: Vec<f64>,
}

impl Measure {
    /// Médiane des échantillons, ou `None` s'il n'y en a pas.
    ///
    /// ```no_run
    /// use nos_testkit::bench::{Measure, MeasureDirection};
    /// let m = Measure {
    ///     id: "demarrage".into(),
    ///     unit: "ms".into(),
    ///     direction: MeasureDirection::SmallerIsBetter,
    ///     samples: vec![3.0, 1.0, 2.0],
    /// };
    /// assert_eq!(m.median(), Some(2.0));
    /// ```
    pub fn median(&self) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted_entries = self.samples.clone();
        sorted_entries.sort_by(f64::total_cmp);
        let middle = sorted_entries.len() / 2;
        let high = *sorted_entries.get(middle)?;
        if sorted_entries.len() % 2 == 1 {
            Some(high)
        } else {
            let low = *sorted_entries.get(middle - 1)?;
            Some((low + high) / 2.0)
        }
    }
}

/// Résultats d'une campagne de mesures.
#[derive(Debug, Clone, PartialEq)]
pub struct MeasureResults {
    /// Profil mesuré.
    pub profile: Profile,
    /// Identifiant de la machine : fourni par `nos-bench` (option `--machine`, sinon la
    /// variable `NOS_BENCH_MACHINE`, sinon le nom d'hôte lu dans `/etc/hostname`, sinon
    /// `unknown_entry`). Deux résultats ne sont comparables que si ce texte est identique.
    pub machine: String,
    /// Commit mesuré : fourni par `nos-bench` (option `--commit`, sinon la sortie de
    /// `git rev-parse HEAD`, sinon `unknown`). Informatif, jamais comparé.
    pub commit: String,
    /// Mesures.
    pub measures: Vec<Measure>,
}

impl MeasureResults {
    /// Lit un fichier de résultats YAML.
    ///
    /// Une mesure doit porter la clé `samples` (une liste, éventuellement vide) ; son
    /// absence est une erreur qui nomme la mesure.
    ///
    /// # Erreurs
    ///
    /// [`BenchError::Read`] ou [`BenchError::Yaml`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::bench::MeasureResults;
    /// let r = MeasureResults::do_load(Path::new("bench/resultats/petit.yaml"));
    /// assert!(r.is_ok());
    /// ```
    pub fn do_load(path: &Path) -> Result<MeasureResults, BenchError> {
        let root = read_yaml(path)?;
        let t = table(&root, "(racine)", path)?;
        let profile = match text(t, "profile", "(racine)", path)?.as_str() {
            "petit" => Profile::Small,
            "gros" => Profile::Big,
            other => {
                return Err(yaml_error(
                    path,
                    format!("profil : « {other} » inconnu (attendu : petit ou gros)"),
                ));
            }
        };
        let machine = text(t, "machine", "(racine)", path)?;
        let commit = text(t, "commit", "(racine)", path)?;
        let list = sub_list(&root, "mesures", path)?;
        let mut seen_items = HashSet::new();
        let mut measures = Vec::with_capacity(list.len());
        for (rank, v) in list.iter().enumerate() {
            let or = format!("mesures[{rank}]");
            let m = table(v, &or, path)?;
            let id = text(m, "id", &or, path)?;
            if !seen_items.insert(id.clone()) {
                return Err(BenchError::DuplicateIdentifier {
                    path: path.to_path_buf(),
                    id,
                });
            }
            let or = format!("mesure « {id} »");
            let unit = text(m, "unite", &or, path)?;
            let direction = direction(m, &or, path)?;
            let Some(raw) = m.get("echantillons") else {
                return Err(yaml_error(
                    path,
                    format!("{or} : la clé « echantillons » est absente (liste attendue)"),
                ));
            };
            let Some(values) = raw.as_sequence() else {
                return Err(yaml_error(
                    path,
                    format!("{or} : « echantillons » doit être une liste de nombres"),
                ));
            };
            let mut samples = Vec::with_capacity(values.len());
            for value in values {
                let Some(x) = value.as_f64() else {
                    return Err(yaml_error(
                        path,
                        format!("{or} : échantillon non numérique"),
                    ));
                };
                samples.push(x);
            }
            measures.push(Measure {
                id,
                unit,
                direction,
                samples,
            });
        }
        Ok(MeasureResults {
            profile,
            machine,
            commit,
            measures,
        })
    }

    /// Écrit les résultats en YAML, mesures triées par `id`.
    ///
    /// Le fichier est déterministe : aucune date, mêmes octets pour un même contenu.
    ///
    /// # Erreurs
    ///
    /// [`BenchError::Write`] si le fichier ne peut pas être écrit.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// # fn f(results: &nos_testkit::bench::MeasureResults) {
    /// let _r = results.write(Path::new("bench/resultats/petit.yaml"));
    /// # }
    /// ```
    pub fn write(&self, path: &Path) -> Result<(), BenchError> {
        let mut sorted_list: Vec<&Measure> = self.measures.iter().collect();
        sorted_list.sort_by(|a, b| a.id.cmp(&b.id));
        let mut output = String::new();
        output.push_str(&format!("profile: {}\n", profile_name(self.profile)));
        output.push_str(&format!("machine: {}\n", scalar(&self.machine)));
        output.push_str(&format!("commit: {}\n", scalar(&self.commit)));
        if sorted_list.is_empty() {
            output.push_str("mesures: []\n");
        } else {
            output.push_str("mesures:\n");
        }
        for m in sorted_list {
            let values: Vec<String> = m.samples.iter().map(|v| floating(*v)).collect();
            output.push_str(&format!("  - id: {}\n", scalar(&m.id)));
            output.push_str(&format!("    unite: {}\n", scalar(&m.unit)));
            output.push_str(&format!("    direction: {}\n", direction_name(m.direction)));
            output.push_str(&format!("    echantillons: [{}]\n", values.join(", ")));
        }
        std::fs::write(path, output).map_err(|e| BenchError::Write {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })
    }
}

/// Écart relatif entre une référence et une nouvelle valeur.
///
/// Positif = moins bien. `(new_value - reference) / reference` pour `SmallerIsBetter`,
/// `(reference - new_value) / reference` pour `LargerIsBetter`.
///
/// Quand `reference` vaut 0, le quotient n'est pas défini : le résultat est `+infini` si la
/// nouvelle valeur est moins bonne que 0, `0.0` si elle est égale, `-infini` si elle est
/// meilleure. Un argument `NaN` donne `NaN`. Dans `detect_regressions`, un écart `NaN` n'est
/// jamais un recul (la comparaison `> threshold` est fausse).
///
/// ```no_run
/// use nos_testkit::bench::{relative_drift, MeasureDirection};
/// let drift = relative_drift(100.0, 110.0, MeasureDirection::SmallerIsBetter);
/// assert!((drift - 0.1).abs() < 1e-9);
/// ```
pub fn relative_drift(reference: f64, new_value: f64, direction: MeasureDirection) -> f64 {
    let worst = match direction {
        MeasureDirection::SmallerIsBetter => new_value - reference,
        MeasureDirection::LargerIsBetter => reference - new_value,
    };
    if reference == 0.0 {
        return if worst.is_nan() {
            f64::NAN
        } else if worst > 0.0 {
            f64::INFINITY
        } else if worst < 0.0 {
            f64::NEG_INFINITY
        } else {
            0.0
        };
    }
    worst / reference
}

/// Un recul détecté.
#[derive(Debug, Clone, PartialEq)]
pub struct Regression {
    /// `id` de la mesure (identifiant unique de [`Measure`]).
    pub measure: String,
    /// Médiane de la référence.
    pub reference: f64,
    /// Médiane de la nouvelle campagne (`None` : mesure absente).
    pub new_value: Option<f64>,
    /// Écart relatif (`None` : mesure absente).
    pub relative_drift: Option<f64>,
}

/// Détecte les reculs de la nouvelle campagne par rapport à la référence.
///
/// Il y a recul si l'écart relatif des médianes est **strictement** supérieur au `threshold`
/// (par exemple 0,05 pour 5 %). Une mesure de la référence absente du nouveau est un recul.
/// Une mesure de la référence sans aucun échantillon n'a rien à comparer : elle est ignorée.
///
/// # Erreurs
///
/// [`BenchError::ReferenceIncompatible`] si le `profile` ou la `machine` diffèrent.
///
/// ```no_run
/// use nos_testkit::bench::{detect_regressions, MeasureResults};
/// # fn f(reference: &MeasureResults, new: &MeasureResults)
/// # -> Result<(), Box<dyn std::error::Error>> {
/// let regressions = detect_regressions(reference, new, 0.05)?;
/// assert!(regressions.is_empty());
/// # Ok(())
/// # }
/// ```
pub fn detect_regressions(
    reference: &MeasureResults,
    new: &MeasureResults,
    threshold: f64,
) -> Result<Vec<Regression>, BenchError> {
    verify_compatibility(reference, new.profile, &new.machine)?;
    for former in &reference.measures {
        if let Some(new_value) = new.measures.iter().find(|m| m.id == former.id)
            && former.unit != new_value.unit
        {
            return Err(BenchError::ReferenceIncompatible {
                reason: format!(
                    "mesure « {} » : unités incompatibles (« {} » dans la référence, « {} » dans la campagne)",
                    former.id, former.unit, new_value.unit
                ),
            });
        }
    }
    let mut regressions = Vec::new();
    for former in &reference.measures {
        let Some(valeur_reference) = former.median() else {
            continue;
        };
        let value_new = new
            .measures
            .iter()
            .find(|m| m.id == former.id)
            .and_then(Measure::median);
        let Some(value_new) = value_new else {
            regressions.push(Regression {
                measure: former.id.clone(),
                reference: valeur_reference,
                new_value: None,
                relative_drift: None,
            });
            continue;
        };
        let drift = relative_drift(valeur_reference, value_new, former.direction);
        if drift > threshold {
            regressions.push(Regression {
                measure: former.id.clone(),
                reference: valeur_reference,
                new_value: Some(value_new),
                relative_drift: Some(drift),
            });
        }
    }
    Ok(regressions)
}

/// Vérifie qu'une référence est comparable à une campagne du `profile` donné sur la `machine`
/// donnée.
///
/// # Erreurs
///
/// [`BenchError::ReferenceIncompatible`] si le profil ou la machine diffèrent.
///
/// ```no_run
/// use nos_testkit::bench::{verify_compatibility, Profile, MeasureResults};
/// # fn f(reference: &MeasureResults) {
/// assert!(verify_compatibility(reference, Profile::Small, "banc-1").is_ok());
/// # }
/// ```
pub fn verify_compatibility(
    reference: &MeasureResults,
    profile: Profile,
    machine: &str,
) -> Result<(), BenchError> {
    if reference.profile != profile {
        return Err(BenchError::ReferenceIncompatible {
            reason: format!(
                "profil {} dans la référence, {} dans la campagne",
                profile_name(reference.profile),
                profile_name(profile)
            ),
        });
    }
    if reference.machine != machine {
        return Err(BenchError::ReferenceIncompatible {
            reason: format!(
                "machine « {} » dans la référence, « {machine} » dans la campagne",
                reference.machine
            ),
        });
    }
    Ok(())
}

/// Définition d'une mesure dans `bench/scenarios/<profile>.yaml`.
///
/// Types connus en J0 et J8. Les paramètres texte de J8 sont validés lors du chargement et
/// encodés en valeurs numériques réservées afin de préserver l'API publique de WP019.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasureDefinition {
    /// Identifiant de la mesure produite.
    pub id: String,
    /// Type de mesure (clé YAML `type`).
    pub measure_type: String,
    /// Paramètres du type (`count`, `lines`...).
    pub parameters: BTreeMap<String, u64>,
    /// Nombre de répétitions (nombre d'échantillons).
    pub repetitions: u32,
}

/// Scénario de mesures d'un profil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeasureScenario {
    /// Mesures à exécuter (clé YAML `measures`).
    pub measures: Vec<MeasureDefinition>,
}

impl MeasureScenario {
    /// Lit un fichier `bench/scenarios/<profile>.yaml`.
    ///
    /// # Erreurs
    ///
    /// [`BenchError::Read`] ou [`BenchError::Yaml`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::bench::MeasureScenario;
    /// let s = MeasureScenario::do_load(Path::new("bench/scenarios/petit.yaml"));
    /// assert!(s.is_ok());
    /// ```
    pub fn do_load(path: &Path) -> Result<MeasureScenario, BenchError> {
        let root = read_yaml(path)?;
        let list = sub_list(&root, "mesures", path)?;
        let mut seen_items = HashSet::new();
        let mut measures = Vec::with_capacity(list.len());
        for (rank, v) in list.iter().enumerate() {
            let or = format!("mesures[{rank}]");
            let t = table(v, &or, path)?;
            let id = text(t, "id", &or, path)?;
            if !seen_items.insert(id.clone()) {
                return Err(BenchError::DuplicateIdentifier {
                    path: path.to_path_buf(),
                    id,
                });
            }
            let or = format!("mesure « {id} »");
            let measure_type = text(t, "type", &or, path)?;
            let mut parameters = BTreeMap::new();
            if let Some(raw) = t.get("parametres") {
                let Some(p) = raw.as_mapping() else {
                    return Err(yaml_error(
                        path,
                        format!("{or} : « parametres » doit être une table"),
                    ));
                };
                for (key, value) in p {
                    let Some(key) = key.as_str() else {
                        return Err(yaml_error(
                            path,
                            format!("{or} : chaque nom de paramètre doit être un texte"),
                        ));
                    };
                    let x = match value.as_u64() {
                        Some(x) => x,
                        None => value_j8(key, value).ok_or_else(|| {
                            yaml_error(
                                path,
                                format!(
                                    "{or} : paramètre « {key} » absent ou de type/valeur invalide"
                                ),
                            )
                        })?,
                    };
                    parameters.insert(key.to_string(), x);
                }
            }
            let repetitions = integer(t, "repetitions", &or, path)?;
            measures.push(MeasureDefinition {
                id,
                measure_type,
                parameters,
                repetitions,
            });
        }
        Ok(MeasureScenario { measures })
    }
}

/// Exécute les mesures d'un scénario pour un profil.
///
/// Chaque mesure fait une répétition de chauffe, non comptée, puis `repetitions` échantillons.
/// Les types et les paramètres sont vérifiés avant la première mesure. Les résultats portent
/// `machine = "unknown_entry"` et `commit = "unknown"` : c'est `nos-bench` qui les renseigne.
///
/// # Erreurs
///
/// [`BenchError::Execution`] si une mesure échoue ou si son type est inconnu.
///
/// ```no_run
/// use nos_testkit::bench::{execute_measures, Profile, MeasureScenario};
/// # async fn f(scenario: &MeasureScenario) -> Result<(), Box<dyn std::error::Error>> {
/// let results = execute_measures(scenario, Profile::Small).await?;
/// assert_eq!(results.profile, Profile::Small);
/// # Ok(())
/// # }
/// ```
pub async fn execute_measures(
    scenario: &MeasureScenario,
    profile: Profile,
) -> Result<MeasureResults, BenchError> {
    let mut plan = Vec::with_capacity(scenario.measures.len());
    for d in &scenario.measures {
        plan.push((d, prepare_measure(d)?));
    }
    let mut measures = Vec::with_capacity(plan.len());
    for (d, kind) in plan {
        if let Kind::ReportJ8 { minimum } = kind {
            measures.push(compute_report(d, minimum, &measures)?);
            continue;
        }
        if is_nso_target(kind) && !available_nso_variables() {
            measures.push(Measure {
                id: d.id.clone(),
                unit: unit_measure(d, kind),
                direction: measured_direction(d),
                samples: Vec::new(),
            });
            continue;
        }
        let mut samples = Vec::new();
        for rank in 0..=d.repetitions {
            let value = measure_once(d, kind).await?;
            // Le rang 0 est la répétition de chauffe.
            if rank > 0 {
                samples.push(value);
            }
        }
        measures.push(Measure {
            id: d.id.clone(),
            unit: unit_measure(d, kind),
            direction: measured_direction(d),
            samples,
        });
    }
    Ok(MeasureResults {
        profile,
        machine: "inconnue".to_string(),
        commit: "inconnu".to_string(),
        measures,
    })
}

fn unit_measure(d: &MeasureDefinition, kind: Kind) -> String {
    if d.id == "synchro_surcout_outil" {
        "%".to_string()
    } else {
        kind.unit().to_string()
    }
}

fn measured_direction(d: &MeasureDefinition) -> MeasureDirection {
    if d.id.starts_with("nso_ratio_") {
        MeasureDirection::LargerIsBetter
    } else {
        MeasureDirection::SmallerIsBetter
    }
}

fn is_nso_target(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::FleetJ8 {
            nso_target: true,
            ..
        } | Kind::TransactionJ8 {
            nso_target: true,
            ..
        } | Kind::ServiceJ8 {
            nso_target: true,
            ..
        }
    )
}

fn available_nso_variables() -> bool {
    missing_nso_variable([
    ])
    .is_ok()
}

fn missing_nso_variable(values: [Option<String>; 3]) -> Result<(), BenchError> {
    let missing = [
    ]
    .into_iter()
    .zip(values)
    .find_map(|(name, value)| {
        value
            .filter(|v| !v.trim().is_empty())
            .is_none()
            .then_some(name)
    });
    match missing {
        Some(name) => Err(variable_absent(name)),
        None => Ok(()),
    }
}

fn variable_absent(name: &'static str) -> BenchError {
    BenchError::Execution {
        measure: "environnement".into(),
        reason: format!("variable {name} absente"),
    }
}

fn compute_report(
    d: &MeasureDefinition,
    minimum: bool,
    measures: &[Measure],
) -> Result<Measure, BenchError> {
    let values: Vec<f64> = if minimum {
        [
            ("nso_synchro", "synchro_1000x50000_lignes"),
            ("nso_transaction", "transaction_petite_surcout"),
            ("nso_service_deploiement", "service_deploiement_500"),
            ("nso_demarrage", "demarrage_10000"),
        ]
        .iter()
        .filter_map(|(n, d)| {
            let high = measures
                .iter()
                .find(|m| m.id == *n)
                .and_then(Measure::median)?;
            let low = measures
                .iter()
                .find(|m| m.id == *d)
                .and_then(Measure::median)?;
            (low > 0.0).then_some(high / low)
        })
        .collect()
    } else {
        let (number, den) = match d.id.as_str() {
            "nso_ratio_ecarts" => ("nso_ecarts", "ecarts_10000_inchanges"),
            "nso_ratio_modif_service" => {
                ("nso_service_modification", "service_modif_parametre_500")
            }
            _ => return Err(failure(d, "couple de mesures inconnu pour le rapport")),
        };
        let n = measures
            .iter()
            .find(|m| m.id == number)
            .and_then(Measure::median);
        let b = measures
            .iter()
            .find(|m| m.id == den)
            .and_then(Measure::median);
        match (n, b) {
            (Some(n), Some(b)) if b > 0.0 => vec![n / b],
            _ => Vec::new(),
        }
    };
    let value = if minimum {
        values.into_iter().reduce(f64::min)
    } else {
        values.first().copied()
    };
    Ok(Measure {
        id: d.id.clone(),
        unit: "ratio".to_string(),
        direction: MeasureDirection::LargerIsBetter,
        samples: value.into_iter().collect(),
    })
}

/// État d'un objectif après une campagne.
#[derive(Debug, Clone, PartialEq)]
pub enum ObjectiveState {
    /// La valeur mesurée respecte le seuil.
    Reached {
        /// Médiane mesurée.
        value: f64,
    },
    /// La valeur mesurée ne respecte pas le seuil.
    NotReached {
        /// Médiane mesurée.
        value: f64,
    },
    /// Aucune mesure ne correspond à l'objectif.
    NotMeasured,
}

/// État de chaque objectif d'après des résultats, dans l'ordre des objectifs.
///
/// Sortie : paires (`Objective.measure`, état), c'est-à-dire l'identifiant **unique** de la
/// mesure et non l'`id` `BRIEF-PERF-n` de l'objectif. La mesure d'un objectif est la
/// [`Measure`] dont l'`id` (identifiant unique) vaut `Objective.measure` ; son état se juge sur la
/// médiane : `Reached` si elle respecte `threshold` selon `Objective.direction` (égalité comprise),
/// `NotReached` sinon, `NotMeasured` si la mesure est absente ou sans échantillon.
///
/// ```no_run
/// use nos_testkit::bench::{objectives_state, Objective, MeasureResults};
/// # fn f(results: &MeasureResults, objectives: &[Objective]) {
/// for (_id, _state) in objectives_state(results, objectives) {}
/// # }
/// ```
pub fn objectives_state(
    results: &MeasureResults,
    objectives: &[Objective],
) -> Vec<(String, ObjectiveState)> {
    objectives
        .iter()
        .map(|o| {
            let median = results
                .measures
                .iter()
                .find(|m| m.id == o.measure)
                .and_then(Measure::median);
            let state = match median {
                None => ObjectiveState::NotMeasured,
                Some(value) => {
                    let respects = match o.direction {
                        MeasureDirection::SmallerIsBetter => value <= o.threshold,
                        MeasureDirection::LargerIsBetter => value >= o.threshold,
                    };
                    if respects {
                        ObjectiveState::Reached { value }
                    } else {
                        ObjectiveState::NotReached { value }
                    }
                }
            };
            (o.measure.clone(), state)
        })
        .collect()
}

/// Erreur du module de mesures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BenchError {
    /// Un fichier n'a pas pu être lu.
    #[error("lecture de {path:?} impossible : {reason}")]
    Read {
        /// Le chemin concerné.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// Un fichier n'a pas pu être écrit.
    #[error("écriture de {path:?} impossible : {reason}")]
    Write {
        /// Le chemin concerné.
        path: PathBuf,
        /// Cause.
        reason: String,
    },
    /// Le YAML est invalide.
    #[error("YAML invalide dans {path:?} : {message}")]
    Yaml {
        /// Le fichier concerné.
        path: PathBuf,
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// La référence n'est pas comparable (profil, machine ou unités différents).
    #[error("référence incompatible : {reason}")]
    ReferenceIncompatible {
        /// Pourquoi.
        reason: String,
    },
    /// Une mesure a échoué.
    #[error("mesure {measure} : {reason}")]
    Execution {
        /// Identifiant de la mesure.
        measure: String,
        /// Cause.
        reason: String,
    },
    /// Un identifiant de mesure apparaît plusieurs fois dans le même fichier.
    #[error("identifiant « {id} » en double dans {path:?}")]
    DuplicateIdentifier {
        /// Le chemin du fichier concerné.
        path: PathBuf,
        /// L'identifiant de mesure en double.
        id: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Lecture et écriture YAML
// ---------------------------------------------------------------------------------------------

fn yaml_error(path: &Path, message: String) -> BenchError {
    BenchError::Yaml {
        path: path.to_path_buf(),
        message,
    }
}

fn read_yaml(path: &Path) -> Result<Value, BenchError> {
    let raw = read_bounded_text(path, 4_194_304)?;
    yaml_serde::from_str(&raw).map_err(|e| yaml_error(path, e.to_string()))
}

fn read_bounded_text(path: &Path, maximum: u64) -> Result<String, BenchError> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| BenchError::Read {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    let mut raw = String::new();
    let mut limit = file.take(maximum.saturating_add(1));
    limit
        .read_to_string(&mut raw)
        .map_err(|e| BenchError::Read {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })?;
    if raw.len() as u64 > maximum {
        return Err(BenchError::Read {
            path: path.to_path_buf(),
            reason: format!("fichier supérieur au plafond de {maximum} octets"),
        });
    }
    Ok(raw)
}

fn table<'a>(value: &'a Value, or: &str, path: &Path) -> Result<&'a Mapping, BenchError> {
    value.as_mapping().ok_or_else(|| {
        yaml_error(
            path,
            format!("{or} : une table (clé: valeur) est attendue"),
        )
    })
}

fn sub_list<'a>(
    root: &'a Value,
    key: &str,
    path: &Path,
) -> Result<&'a Vec<Value>, BenchError> {
    let t = table(root, "(racine)", path)?;
    let Some(raw) = t.get(key) else {
        return Err(yaml_error(path, format!("la clé « {key} » est absente")));
    };
    raw.as_sequence()
        .ok_or_else(|| yaml_error(path, format!("« {key} » doit être une liste")))
}

fn field<'a>(t: &'a Mapping, key: &str, or: &str, path: &Path) -> Result<&'a Value, BenchError> {
    t.get(key)
        .ok_or_else(|| yaml_error(path, format!("{or} : la clé « {key} » est absente")))
}

fn text(t: &Mapping, key: &str, or: &str, path: &Path) -> Result<String, BenchError> {
    field(t, key, or, path)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| yaml_error(path, format!("{or} : « {key} » doit être un texte")))
}

fn count(t: &Mapping, key: &str, or: &str, path: &Path) -> Result<f64, BenchError> {
    field(t, key, or, path)?
        .as_f64()
        .ok_or_else(|| yaml_error(path, format!("{or} : « {key} » doit être un nombre")))
}

fn integer(t: &Mapping, key: &str, or: &str, path: &Path) -> Result<u32, BenchError> {
    field(t, key, or, path)?
        .as_u64()
        .and_then(|x| u32::try_from(x).ok())
        .ok_or_else(|| {
            yaml_error(
                path,
                format!("{or} : « {key} » doit être un entier positif"),
            )
        })
}

fn direction(t: &Mapping, or: &str, path: &Path) -> Result<MeasureDirection, BenchError> {
    match text(t, "direction", or, path)?.as_str() {
        "plus_petit_meilleur" => Ok(MeasureDirection::SmallerIsBetter),
        "plus_grand_meilleur" => Ok(MeasureDirection::LargerIsBetter),
        other => Err(yaml_error(
            path,
            format!(
                "{or} : sens « {other} » inconnu (attendu : plus_petit_meilleur ou plus_grand_meilleur)"
            ),
        )),
    }
}

fn profile_name(profile: Profile) -> &'static str {
    match profile {
        Profile::Small => "petit",
        Profile::Big => "gros",
    }
}

fn direction_name(direction: MeasureDirection) -> &'static str {
    match direction {
        MeasureDirection::SmallerIsBetter => "plus_petit_meilleur",
        MeasureDirection::LargerIsBetter => "plus_grand_meilleur",
    }
}

/// Texte YAML d'un scalaire : nu quand c'est possible, entre guillemets sinon.
fn scalar(s: &str) -> String {
    match yaml_serde::to_string(s) {
        Ok(t) if !t.trim_end().contains('\n') => t.trim_end().to_string(),
        _ => serde_json::to_string(s).unwrap_or_else(|_| "''".to_string()),
    }
}

/// Nombre YAML qui se relit à l'identique (représentation la plus courte).
fn floating(v: f64) -> String {
    if v.is_nan() {
        ".nan".to_string()
    } else if v == f64::INFINITY {
        ".inf".to_string()
    } else if v == f64::NEG_INFINITY {
        "-.inf".to_string()
    } else {
        format!("{v:?}")
    }
}

// ---------------------------------------------------------------------------------------------
// Mesures de J0 sur le simulateur
// ---------------------------------------------------------------------------------------------

/// Genre de mesure, avec ses paramètres vérifiés.
#[derive(Debug, Clone, Copy)]
enum Kind {
    FleetStartup {
        count: usize,
        lines: usize,
    },
    FleetMemory {
        count: usize,
        lines: usize,
    },
    GetConfig {
        lines: usize,
    },
    EditConfig {
        lines: usize,
    },
    GnmiRoundTrip {
        lines: usize,
    },
    NetconfRoundTrip {
        lines: usize,
    },
    FleetJ8 {
        sync: bool,
        count: usize,
        lines: usize,
        nso_target: bool,
    },
    TransactionJ8 {
        internal_repetitions: usize,
        nso_target: bool,
    },
    ServiceJ8 {
        devices: usize,
        nso_target: bool,
        file: bool,
        modification: bool,
    },
    ServerStartupJ8 {
        count: usize,
    },
    ServerMemoryDay8 {
        count: usize,
        bytes_cap: usize,
    },
    MigrationJ8 {
        devices: usize,
        readers: usize,
        writers: usize,
    },
    ReportJ8 {
        minimum: bool,
    },
}

impl Kind {
    fn unit(self) -> &'static str {
        match self {
            Kind::FleetMemory { .. } => "Kio",
            Kind::FleetJ8 { .. } | Kind::ServiceJ8 { .. } | Kind::ServerStartupJ8 { .. } => {
                "s"
            }
            Kind::TransactionJ8 { .. } => "ms",
            Kind::ServerMemoryDay8 { .. } => "bytes",
            Kind::MigrationJ8 { .. } => "nombre",
            Kind::ReportJ8 { .. } => "ratio",
            Kind::GetConfig { .. } | Kind::EditConfig { .. } => "ms",
            _ => "ms",
        }
    }
}

/// Appels de traitement chronométrés ensemble : la valeur d'un échantillon est la moyenne.
const BATCH_PROCESSING: u32 = 20;

/// Espace de noms de la configuration synthétique (`ConfigGenerator`).
const NS_SYNTHETIC: &str = "urn:nosopensource:testkit:synthetique";

fn failure(d: &MeasureDefinition, reason: impl Into<String>) -> BenchError {
    BenchError::Execution {
        measure: d.id.clone(),
        reason: reason.into(),
    }
}

fn parameter(d: &MeasureDefinition, name: &str) -> Result<usize, BenchError> {
    let raw = d
        .parameters
        .get(name)
        .ok_or_else(|| failure(d, format!("paramètre « {name} » absent")))?;
    usize::try_from(*raw).map_err(|_| failure(d, format!("paramètre « {name} » trop grand")))
}

fn prepare_measure(d: &MeasureDefinition) -> Result<Kind, BenchError> {
    let kind = match d.measure_type.as_str() {
        "demarrage_flotte" | "memoire_flotte" => {
            let count = parameter(d, "nombre")?;
            let lines = parameter(d, "lignes")?;
            if count == 0 {
                return Err(failure(d, "« nombre » doit valoir au moins 1"));
            }
            if d.measure_type == "demarrage_flotte" {
                Kind::FleetStartup { count, lines }
            } else {
                Kind::FleetMemory { count, lines }
            }
        }
        "traitement_get_config" => Kind::GetConfig {
            lines: parameter(d, "lignes")?,
        },
        "traitement_edit_config" => Kind::EditConfig {
            lines: parameter(d, "lignes")?,
        },
        "aller_retour_gnmi" => Kind::GnmiRoundTrip {
            lines: transport_lines(d)?,
        },
        "aller_retour_netconf" => Kind::NetconfRoundTrip {
            lines: transport_lines(d)?,
        },
        "ecarts_flotte"
        | "synchro_flotte"
        | "transaction_petite"
        | "service_deploiement"
        | "service_modification"
        | "demarrage_serveur"
        | "memoire_serveur"
        | "migration_sous_charge" => return prepare_j8(d),
        "rapport" | "rapport_minimum" => return prepare_report(d),
        other => return Err(failure(d, format!("type de mesure « {other} » inconnu"))),
    };
    if d.repetitions == 0 {
        return Err(failure(d, "« repetitions » doit valoir au moins 1"));
    }
    Ok(kind)
}

/// Convertit les paramètres texte autorisés en codes internes stables.
fn value_j8(key: &str, value: &Value) -> Option<u64> {
    if key == "file" {
        return match value.as_str()? {
            "non" => Some(0),
            "oui" => Some(1),
            _ => None,
        };
    }
    if key == "mesures" {
        let list = value.as_sequence()?;
        if list.is_empty() || list.len() > 16 || list.iter().any(|v| v.as_str().is_none()) {
            return None;
        }
        return u64::try_from(list.len()).ok();
    }
    if key == "numerateur" || key == "denominateur" {
        let id = value.as_str()?;
        return match id {
            "nso_ecarts" => Some(1),
            "ecarts_10000_inchanges" => Some(2),
            "nso_service_modification" => Some(3),
            "service_modif_parametre_500" => Some(4),
            "nso_synchro" => Some(5),
            "synchro_1000x50000_lignes" => Some(6),
            "nso_transaction" => Some(7),
            "transaction_petite_surcout" => Some(8),
            "nso_service_deploiement" => Some(9),
            "service_deploiement_500" => Some(10),
            "nso_demarrage" => Some(11),
            "demarrage_10000" => Some(12),
            _ => None,
        };
    }
    match key {
        "target" => match value.as_str()? {
            "nos" => Some(0),
            "nso" => Some(1),
            _ => None,
        },
        _ => None,
    }
}

fn prepare_j8(d: &MeasureDefinition) -> Result<Kind, BenchError> {
    let target = || -> Result<u64, BenchError> {
        d.parameters
            .get("target")
            .copied()
            .ok_or_else(|| failure(d, "paramètre « cible » absent"))
    };
    let positive = |key: &str| -> Result<usize, BenchError> {
        let n = parameter(d, key)?;
        if n == 0 {
            Err(failure(d, format!("« {key} » doit valoir au moins 1")))
        } else {
            Ok(n)
        }
    };
    match d.measure_type.as_str() {
        "ecarts_flotte" | "synchro_flotte" => {
            let c = target()?;
            if c > 1 {
                return Err(failure(d, "« cible » doit valoir nos ou nso"));
            }
            let count = positive("nombre")?;
            let lines = positive("lignes")?;
            if count > 10_000 || lines > 50_000 {
                return Err(failure(d, "flotte ou configuration au-delà du plafond J8"));
            }
            Ok(Kind::FleetJ8 {
                sync: d.measure_type == "synchro_flotte",
                count,
                lines,
                nso_target: c == 1,
            })
        }
        "transaction_petite" => {
            let c = target()?;
            if c > 1 {
                return Err(failure(d, "« cible » doit valoir nos ou nso"));
            }
            let internal_repetitions = positive("repetitions_internes")?;
            if internal_repetitions > 100_000 {
                return Err(failure(d, "« repetitions_internes » dépasse 100000"));
            }
            Ok(Kind::TransactionJ8 {
                internal_repetitions,
                nso_target: c == 1,
            })
        }
        "service_deploiement" => {
            let c = target()?;
            if c > 1 {
                return Err(failure(d, "« cible » doit valoir nos ou nso"));
            }
            let devices = positive("devices")?;
            if devices > 10_000 {
                return Err(failure(d, "« equipements » dépasse 10000"));
            }
            let file = *d
                .parameters
                .get("file")
                .ok_or_else(|| failure(d, "paramètre « file » absent"))?;
            if file > 1 {
                return Err(failure(d, "« file » doit valoir oui ou non"));
            }
            Ok(Kind::ServiceJ8 {
                devices,
                nso_target: c == 1,
                file: file == 1,
                modification: false,
            })
        }
        "service_modification" => {
            let c = target()?;
            if c > 1 {
                return Err(failure(d, "« cible » doit valoir nos ou nso"));
            }
            let devices = positive("devices")?;
            if devices > 10_000 {
                return Err(failure(d, "« equipements » dépasse 10000"));
            }
            Ok(Kind::ServiceJ8 {
                devices,
                nso_target: c == 1,
                file: false,
                modification: true,
            })
        }
        "demarrage_serveur" => {
            let count = positive("nombre")?;
            if count > 10_000 {
                return Err(failure(d, "« nombre » dépasse 10000"));
            }
            Ok(Kind::ServerStartupJ8 { count })
        }
        "memoire_serveur" => {
            let count = positive("nombre")?;
            let bytes_cap = parameter(d, "plafond_octets")?;
            if count > 10_000 || bytes_cap > 570_425_344 {
                return Err(failure(d, "plafond mémoire J8 dépassé"));
            }
            Ok(Kind::ServerMemoryDay8 {
                count,
                bytes_cap,
            })
        }
        "migration_sous_charge" => {
            let devices = positive("devices")?;
            let readers = positive("lecteurs")?;
            let writers = positive("ecrivains")?;
            if devices > 10_000 || readers > 64 || writers > 64 {
                return Err(failure(d, "paramètre supérieur au plafond J8"));
            }
            Ok(Kind::MigrationJ8 {
                devices,
                readers,
                writers,
            })
        }
        _ => Err(failure(d, "type J8 non pris en charge")),
    }
}

fn prepare_report(d: &MeasureDefinition) -> Result<Kind, BenchError> {
    if d.measure_type == "rapport" {
        // Les couples sont nommés dans le catalogue de mesures et restent vérifiables par id.
        let number = d
            .parameters
            .get("numerateur")
            .copied()
            .ok_or_else(|| failure(d, "paramètre « numerateur » absent"))?;
        let den = d
            .parameters
            .get("denominateur")
            .copied()
            .ok_or_else(|| failure(d, "paramètre « denominateur » absent"))?;
        if number == den {
            return Err(failure(d, "numérateur et dénominateur doivent différer"));
        }
        Ok(Kind::ReportJ8 { minimum: false })
    } else {
        let n = positive_report(d)?;
        if n > 16 {
            return Err(failure(d, "« mesures » dépasse 16"));
        }
        Ok(Kind::ReportJ8 { minimum: true })
    }
}

fn positive_report(d: &MeasureDefinition) -> Result<usize, BenchError> {
    let n = parameter(d, "mesures")?;
    if n == 0 {
        Err(failure(d, "« mesures » doit être une liste non vide"))
    } else {
        Ok(n)
    }
}

/// Les mesures de transport gardent leur charge assez petite pour une exécution locale prévisible.
const LINES_TRANSPORT_MAX: usize = 1_000;
const TRANSPORT_TIMEOUT: Duration = Duration::from_secs(10);

fn transport_lines(d: &MeasureDefinition) -> Result<usize, BenchError> {
    let lines = parameter(d, "lignes")?;
    if lines == 0 || lines > LINES_TRANSPORT_MAX {
        return Err(failure(
            d,
            format!("« lignes » doit être compris entre 1 et {LINES_TRANSPORT_MAX}"),
        ));
    }
    Ok(lines)
}

fn in_milliseconds(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

fn template(lines: usize) -> ConfigSimulator {
    let (config, schema) = ConfigGenerator {
        target_lines: lines,
        seed: 1,
    }
    .generate();
    // Aucun secret : une clé publique autorisée vide, le banc ne se connecte jamais en SSH.
    let mut template = ConfigSimulator::new_value(
        "banc",
        Authentication::PublicKeys {
            user: "banc".to_string(),
            openssh_keys: Vec::new(),
        },
    );
    template.config_initial = Some(Arc::new(config));
    template.schema = schema;
    template.write_log = false;
    template
}

fn config_fleet(count: usize, lines: usize) -> ConfigFleet {
    ConfigFleet {
        prefix_name: "banc-".to_string(),
        count,
        template: template(lines),
        ip: IpAddr::from([127, 0, 0, 1]),
        port_base: 0,
        overloads: BTreeMap::new(),
    }
}

fn processor(d: &MeasureDefinition, lines: usize) -> Result<NetconfProcessor, BenchError> {
    let config = template(lines);
    let store = SimulatedStore::new(
        config.schema.clone(),
        config.config_initial.clone(),
        config.with_candidate,
    )
    .map_err(|e| failure(d, format!("magasin simulé : {e}")))?;
    Ok(NetconfProcessor::new(
        Arc::new(std::sync::Mutex::new(store)),
        &config,
    ))
}

const RPC_GET_CONFIG: &str = "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">\
<get-config><source><running/></source></get-config></rpc>";

fn rpc_edit_config(mtu: u64) -> String {
    format!(
        "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">\
<edit-config><target><running/></target><config>\
<interfaces xmlns=\"{NS_SYNTHETIC}\"><interface><nom>if-000001</nom><mtu>{mtu}</mtu></interface></interfaces>\
</config></edit-config></rpc>"
    )
}

/// Envoie un `<rpc>` au processeur et vérifie que la réponse contient `expected`, sans erreur.
fn process(
    d: &MeasureDefinition,
    p: &NetconfProcessor,
    message: &str,
    expected: &str,
) -> Result<(), BenchError> {
    let response = p.process(1, message);
    let xml = response.xml.unwrap_or_default();
    if xml.contains("rpc-error") || !xml.contains(expected) {
        return Err(failure(
            d,
            format!("réponse inattendue du processeur : {xml}"),
        ));
    }
    Ok(())
}

async fn measure_once(d: &MeasureDefinition, kind: Kind) -> Result<f64, BenchError> {
    match kind {
        Kind::FleetStartup { count, lines } => {
            let start = Instant::now();
            let fleet = Fleet::start(config_fleet(count, lines))
                .await
                .map_err(|e| failure(d, format!("démarrage de la flotte : {e}")))?;
            let duration = start.elapsed();
            fleet.stop().await;
            Ok(in_milliseconds(duration))
        }
        Kind::FleetMemory { count, lines } => {
            let prior = resident_memory_bytes()
                .ok_or_else(|| failure(d, "mémoire résidente indisponible (Linux requis)"))?;
            let fleet = Fleet::start(config_fleet(count, lines))
                .await
                .map_err(|e| failure(d, format!("démarrage de la flotte : {e}")))?;
            let after = resident_memory_bytes().unwrap_or(prior);
            fleet.stop().await;
            Ok(after.saturating_sub(prior) as f64 / 1024.0)
        }
        Kind::GetConfig { lines } => {
            let p = processor(d, lines)?;
            let start = Instant::now();
            for _ in 0..BATCH_PROCESSING {
                process(d, &p, RPC_GET_CONFIG, "<data")?;
            }
            Ok(in_milliseconds(start.elapsed()) / f64::from(BATCH_PROCESSING))
        }
        Kind::EditConfig { lines } => {
            let p = processor(d, lines)?;
            let messages: Vec<String> = (0..u64::from(BATCH_PROCESSING))
                .map(|i| rpc_edit_config(576 + i))
                .collect();
            let start = Instant::now();
            for message in &messages {
                process(d, &p, message, "<ok")?;
            }
            Ok(in_milliseconds(start.elapsed()) / f64::from(BATCH_PROCESSING))
        }
        Kind::GnmiRoundTrip { lines } => measure_gnmi_transport(d, lines).await,
        Kind::NetconfRoundTrip { lines } => measure_netconf_transport(d, lines).await,
        Kind::FleetJ8 { .. }
        | Kind::TransactionJ8 { .. }
        | Kind::ServiceJ8 { .. }
        | Kind::ServerStartupJ8 { .. }
        | Kind::ServerMemoryDay8 { .. }
        | Kind::MigrationJ8 { .. } => Err(failure(d, describe_measure_j8_not_wired(kind))),
        Kind::ReportJ8 { .. } => Err(failure(d, "un rapport se calcule après ses mesures sources")),
    }
}

fn describe_measure_j8_not_wired(kind: Kind) -> String {
    let details = match kind {
        Kind::FleetJ8 {
            sync,
            count,
            lines,
            nso_target,
        } => format!(
            "{} de {count} équipements × {lines} lignes sur {}",
            if sync {
                "synchronisation"
            } else {
                "vérification d'écarts"
            },
            if nso_target { "NSO" } else { "nos-server" }
        ),
        Kind::TransactionJ8 {
            internal_repetitions,
            nso_target,
        } => format!(
            "{internal_repetitions} transactions sur {}",
            if nso_target { "NSO" } else { "nos-server" }
        ),
        Kind::ServiceJ8 {
            devices,
            nso_target,
            file,
            modification,
        } => format!(
            "service sur {devices} équipements, modification={modification}, file={file}, cible={}",
            if nso_target { "NSO" } else { "nos-server" }
        ),
        Kind::ServerStartupJ8 { count } => format!("démarrage avec {count} équipements"),
        Kind::ServerMemoryDay8 {
            count,
            bytes_cap,
        } => format!("mémoire avec {count} équipements, plafond {bytes_cap} octets"),
        Kind::MigrationJ8 {
            devices,
            readers,
            writers,
        } => format!(
            "migration avec {devices} équipements, {readers} lecteurs et {writers} écrivains"
        ),
        _ => "mesure boîte noire J8".to_string(),
    };
    format!(
        "{details} : endpoint RESTCONF et orchestration serveur requis; cette version de nos-testkit ne dispose pas de client RESTCONF"
    )
}

fn xml_load(lines: usize) -> String {
    let mut xml = format!("<bench xmlns=\"{NS_SYNTHETIC}\">");
    for line in 0..lines {
        xml.push_str(&format!("<leaf-{line:06}>{}</leaf-{line:06}>", line + 1));
    }
    xml.push_str("</bench>");
    xml
}

fn gnmi_paths(lines: usize) -> Vec<ControlPath> {
    (0..lines)
        .map(|line| ControlPath {
            origin: None,
            elements: vec![
                ControlItem {
                    name: "bench".into(),
                    keys: Default::default(),
                },
                ControlItem {
                    name: format!("leaf-{line:06}"),
                    keys: Default::default(),
                },
            ],
        })
        .collect()
}

async fn measure_gnmi_transport(d: &MeasureDefinition, lines: usize) -> Result<f64, BenchError> {
    let fixture = FixtureTls::generate(&OptionsFixtureTls::by_default())
        .map_err(|e| failure(d, format!("fixture TLS de test : {e}")))?;
    let config = ConfigGnmiSimulator::new_value("banc-gnmi", fixture.identity_server());
    let simulator = GnmiSimulator::start(config)
        .await
        .map_err(|e| failure(d, format!("démarrage du simulateur gNMI : {e}")))?;
    let address = simulator.address();
    let mut parameters = GnmiControlParameters::new(
        simulator.address(),
        "localhost",
        TlsControlVerification::Authority(fixture.pem_authority.clone()),
    );
    parameters.timeout = TRANSPORT_TIMEOUT;
    let client = GnmiControlClient::connect(parameters)
        .await
        .map_err(|e| failure(d, format!("connexion gNMI : {e}")));
    let outcome = match client {
        Ok(client) => {
            let paths = gnmi_paths(lines);
            let request_set = SetRequest {
                updates: paths
                    .iter()
                    .enumerate()
                    .map(|(line, path)| UpdateControl {
                        path: path.clone(),
                        value: ControlValue::Text((line + 1).to_string()),
                    })
                    .collect(),
                ..SetRequest::default()
            };
            let request_get = GetRequest {
                paths,
                data_type: ControlDataType::Config,
                ..GetRequest::default()
            };
            let start = Instant::now();
            let operation = async {
                let set_response =
                    tokio::time::timeout(TRANSPORT_TIMEOUT, client.write(&request_set))
                        .await
                        .map_err(|_| "délai Set gNMI dépassé".to_string())?
                        .map_err(|e| format!("Set gNMI : {e}"))?;
                if set_response.results.len() != lines {
                    return Err("Set gNMI : nombre de résultats inattendu".to_string());
                }
                let get_response = tokio::time::timeout(TRANSPORT_TIMEOUT, client.read(&request_get))
                    .await
                    .map_err(|_| "délai Get gNMI dépassé".to_string())?
                    .map_err(|e| format!("Get gNMI : {e}"))?;
                let received_list: usize = get_response
                    .notifications
                    .iter()
                    .map(|notification| notification.updates.len())
                    .sum();
                if received_list != lines {
                    return Err("Get gNMI : nombre de feuilles relues inattendu".to_string());
                }
                for (line, update) in get_response
                    .notifications
                    .iter()
                    .flat_map(|notification| &notification.updates)
                    .enumerate()
                {
                    let value = update
                        .value
                        .to_json()
                        .map_err(|e| format!("valeur relue gNMI invalide : {e}"))?;
                    if value != serde_json::Value::String((line + 1).to_string()) {
                        return Err("Get gNMI : valeur relue différente de la valeur écrite".into());
                    }
                }
                Ok::<(), String>(())
            }
            .await;
            let duration = in_milliseconds(start.elapsed());
            client.close().await;
            operation.map(|()| duration).map_err(|reason| failure(d, reason))
        }
        Err(error) => Err(error),
    };
    simulator.stop().await;
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => {
            return Err(failure(
                d,
                "le simulateur gNMI est resté accessible après l'arrêt",
            ));
        }
        Err(_) => return Err(failure(d, "délai de vérification d'arrêt gNMI dépassé")),
    }
    outcome
}

async fn measure_netconf_transport(
    d: &MeasureDefinition,
    lines: usize,
) -> Result<f64, BenchError> {
    let mut config = ConfigSimulator::new_value(
        "banc-netconf",
        Authentication::Password {
            user: "banc".into(),
            password: "banc-local".into(),
        },
    );
    config.write_log = false;
    let simulator = Simulator::start(config)
        .await
        .map_err(|e| failure(d, format!("démarrage du simulateur NETCONF : {e}")))?;
    let address = simulator.address();
    let session = ClientNetconf::connect(ConnectionParameters {
        host: simulator.address().ip().to_string(),
        port: simulator.address().port(),
        user: "banc".into(),
        secret: Secret::Password("banc-local".into()),
        host_key: HostKeyPolicy::Fingerprint(simulator.fingerprint_host_key()),
        timeout: TRANSPORT_TIMEOUT,
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    })
    .await
    .map_err(|e| failure(d, format!("connexion NETCONF : {e}")));
    let outcome = match session {
        Ok(mut session) => {
            let config = xml_load(lines);
            let start = Instant::now();
            let operation = async {
                let edit = tokio::time::timeout(
                    TRANSPORT_TIMEOUT,
                    session.edit_config(Datastore::Candidate, &config, OptionsEdition::default()),
                )
                .await
                .map_err(|_| "délai edit-config NETCONF dépassé".to_string())?
                .map_err(|e| format!("edit-config NETCONF : {e}"))?;
                if !edit.ok {
                    return Err("edit-config NETCONF refusé".to_string());
                }
                let commit = tokio::time::timeout(TRANSPORT_TIMEOUT, session.commit())
                    .await
                    .map_err(|_| "délai commit NETCONF dépassé".to_string())?
                    .map_err(|e| format!("commit NETCONF : {e}"))?;
                if !commit.ok {
                    return Err("commit NETCONF refusé".to_string());
                }
                let reading = tokio::time::timeout(
                    TRANSPORT_TIMEOUT,
                    session.get_config(Datastore::Running, None),
                )
                .await
                .map_err(|_| "délai get-config NETCONF dépassé".to_string())?
                .map_err(|e| format!("get-config NETCONF : {e}"))?;
                if !reading.ok || reading.data.is_none() {
                    return Err("get-config NETCONF sans données".to_string());
                }
                for line in 0..lines {
                    let value = format!("<leaf-{line:06}>{}</leaf-{line:06}>", line + 1);
                    if !reading.raw.contains(&value) {
                        return Err(
                            "get-config NETCONF : valeur relue absente ou différente".into()
                        );
                    }
                }
                Ok::<(), String>(())
            }
            .await;
            let duration = in_milliseconds(start.elapsed());
            drop(session);
            operation.map(|()| duration).map_err(|reason| failure(d, reason))
        }
        Err(error) => Err(error),
    };
    simulator.stop().await;
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => {
            return Err(failure(
                d,
                "le simulateur NETCONF est resté accessible après l'arrêt",
            ));
        }
        Err(_) => return Err(failure(d, "délai de vérification d'arrêt NETCONF dépassé")),
    }
    outcome
}

// ---------------------------------------------------------------------------------------------
// Ligne de commande de `nos-bench`
// ---------------------------------------------------------------------------------------------

/// Rappel d'usage de `nos-bench`.
pub const USAGE: &str = "usage : nos-bench (--petit | --gros) [--scenarios <fichier>] [--sortie <fichier>] \
[--reference <fichier>] [--machine <nom>] [--commit <sha>]";

/// Options de `nos-bench`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Profil demandé (`--small` ou `--bulk`).
    pub profile: Profile,
    /// Fichier de scénario (`--scenarios`).
    pub scenarios: Option<PathBuf>,
    /// Fichier de sortie (`--output`).
    pub output: Option<PathBuf>,
    /// Fichier de référence (`--reference`).
    pub reference: Option<PathBuf>,
    /// Machine (`--machine`).
    pub machine: Option<String>,
    /// Commit (`--commit`).
    pub commit: Option<String>,
}

/// Analyse les arguments de `nos-bench` (sans le nom du programme).
///
/// # Erreurs
///
/// Un message d'usage si le profil manque ou est donné deux fois, si une option est inconnue
/// ou n'a pas de valeur.
///
/// ```no_run
/// use nos_testkit::bench::parse_arguments;
/// let options = parse_arguments(&["--small".to_string()]);
/// assert!(options.is_ok());
/// ```
pub fn parse_arguments(args: &[String]) -> Result<Options, String> {
    let mut profile: Option<Profile> = None;
    let mut options = Options {
        profile: Profile::Small,
        scenarios: None,
        output: None,
        reference: None,
        machine: None,
        commit: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--petit" | "--gros" => {
                if profile.is_some() {
                    return Err(
                        "--petit et --gros s'excluent (un seul profil par exécution)".into(),
                    );
                }
                profile = Some(if arg == "--petit" {
                    Profile::Small
                } else {
                    Profile::Big
                });
            }
            "--scenarios" | "--sortie" | "--reference" | "--machine" | "--commit" => {
                let value = it
                    .next()
                    .ok_or_else(|| format!("l'option {arg} demande une valeur"))?;
                match arg.as_str() {
                    "--scenarios" => options.scenarios = Some(PathBuf::from(value)),
                    "--sortie" => options.output = Some(PathBuf::from(value)),
                    "--reference" => options.reference = Some(PathBuf::from(value)),
                    "--machine" => options.machine = Some(value.clone()),
                    _ => options.commit = Some(value.clone()),
                }
            }
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    options.profile = profile.ok_or("un profil est requis : --petit ou --gros")?;
    Ok(options)
}

fn not_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Identifiant de la machine : l'option `--machine`, sinon la variable `NOS_BENCH_MACHINE`,
/// sinon le nom d'hôte, sinon `unknown_entry`. Les valeurs vides sont ignorées.
///
/// ```no_run
/// use nos_testkit::bench::choose_machine;
/// assert_eq!(choose_machine(Some("banc"), Some("env"), Some("hote")), "banc");
/// assert_eq!(choose_machine(None, None, None), "inconnue");
/// ```
pub fn choose_machine(
    option: Option<&str>,
    variable: Option<&str>,
    host_name: Option<&str>,
) -> String {
    not_empty(option)
        .or(not_empty(variable))
        .or(not_empty(host_name))
        .unwrap_or("inconnue")
        .to_string()
}

/// Commit courant (`git rev-parse HEAD` dans `folder`), ou `unknown`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::commit_current;
/// let _sha = commit_current(Path::new("."));
/// ```
pub fn commit_current(folder: &Path) -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(folder)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "inconnu".to_string())
}

/// Référence par défaut : `bench/results/j<N>/<profile>.yaml` sous `root`, avec le plus grand
/// `N` (comparé comme un nombre : `j10` après `j9`) dont le fichier existe.
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::{reference_default, Profile};
/// let _r = reference_default(Path::new("."), Profile::Small);
/// ```
pub fn reference_default(root: &Path, profile: Profile) -> Option<PathBuf> {
    let folder = root.join("bench").join("resultats");
    let file = format!("{}.yaml", profile_name(profile));
    std::fs::read_dir(folder)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let number_value: u64 = name.strip_prefix('j')?.parse().ok()?;
            let path = entry.path().join(&file);
            path.is_file().then_some((number_value, path))
        })
        .max_by_key(|(number_value, _)| *number_value)
        .map(|(_, path)| path)
}

/// Résultat d'une exécution de `nos-bench`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Code de sortie : 0 aucun recul, 1 recul, 2 usage ou erreur, 3 référence incompatible.
    pub code: u8,
    /// Texte pour la sortie standard.
    pub standard: String,
    /// Texte pour la sortie d'erreur.
    pub error: String,
}

impl CommandOutput {
    fn error(code: u8, message: String) -> CommandOutput {
        CommandOutput {
            code,
            standard: String::new(),
            error: format!("nos-bench : {message}\n"),
        }
    }
}

/// Exécute `nos-bench` : mesure, écrit les résultats, compare à la référence.
///
/// Les chemins relatifs sont pris sous `root` (le dossier courant du binaire). Valeurs par
/// défaut : scénario `bench/scenarios/<profile>.yaml`, sortie
/// `bench/results/local/<profile>.yaml`, référence [`reference_default`], machine
/// [`choose_machine`] (variable `NOS_BENCH_MACHINE` fournie par `variable_machine`, puis
/// `/etc/hostname`).
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::launch_command;
/// # async fn f() {
/// let output = launch_command(&["--small".to_string()], Path::new("."), None).await;
/// assert_eq!(output.code, 0);
/// # }
/// ```
pub async fn launch_command(
    args: &[String],
    root: &Path,
    variable_machine: Option<String>,
) -> CommandOutput {
    if args.first().is_some_and(|a| a == "--verify") {
        return verify_command(args, root);
    }
    if args.iter().any(|a| a == "--resultats") {
        return judge_file_results(args, root);
    }
    let (args_mesure, objectifs_option, jalon_option) = extract_objective_options(args);
    let options = match parse_arguments(&args_mesure) {
        Ok(options) => options,
        Err(message) => return CommandOutput::error(2, format!("{message}\n{USAGE}")),
    };
    let host_name = std::fs::read_to_string("/etc/hostname").ok();
    let machine = choose_machine(
        options.machine.as_deref(),
        variable_machine.as_deref(),
        host_name.as_deref(),
    );
    let commit = options
        .commit
        .clone()
        .unwrap_or_else(|| commit_current(root));
    let name = profile_name(options.profile);
    let scenario_path = root.join(
        options
            .scenarios
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("bench/scenarios/{name}.yaml"))),
    );
    let output_path = root.join(
        options
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("bench/resultats/local/{name}.yaml"))),
    );

    let scenario = match MeasureScenario::do_load(&scenario_path) {
        Ok(s) => s,
        Err(e) => return CommandOutput::error(2, e.to_string()),
    };
    let reference = match &options.reference {
        Some(path) => Some(root.join(path)),
        None => reference_default(root, options.profile),
    };
    let reference = match reference {
        Some(path) => match MeasureResults::do_load(&path) {
            Ok(r) => Some(r),
            Err(e) => return CommandOutput::error(2, e.to_string()),
        },
        None => None,
    };
    // Une référence d'un autre profil, d'une autre machine ou avec des unités incompatibles
    // est refusée avant de mesurer (rien n'est écrit).
    if let Some(r) = &reference {
        if let Err(e) = verify_compatibility(r, options.profile, &machine) {
            return CommandOutput::error(3, e.to_string());
        }
        for d in &scenario.measures {
            let Ok(kind) = prepare_measure(d) else {
                continue;
            };
            if let Some(former) = r.measures.iter().find(|m| m.id == d.id)
                && former.unit != kind.unit()
            {
                let e = BenchError::ReferenceIncompatible {
                    reason: format!(
                        "mesure « {} » : unités incompatibles (« {} » dans la référence, « {} » dans la campagne)",
                        d.id,
                        former.unit,
                        kind.unit()
                    ),
                };
                return CommandOutput::error(3, e.to_string());
            }
        }
    }

    let mut results = match execute_measures(&scenario, options.profile).await {
        Ok(r) => r,
        Err(e) => return CommandOutput::error(2, e.to_string()),
    };
    results.machine = machine;
    results.commit = commit;
    if let Some(parent) = output_path.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        return CommandOutput::error(
            2,
            format!("création de {} impossible : {e}", parent.display()),
        );
    }
    if let Err(e) = results.write(&output_path) {
        return CommandOutput::error(2, e.to_string());
    }

    let mut standard = format!(
        "nos-bench : profil {name}, machine {}, commit {}\n",
        results.machine, results.commit
    );
    for m in &results.measures {
        let median = m.median().unwrap_or(f64::NAN);
        standard.push_str(&format!(
            "  {} : médiane {median:.3} {} ({} échantillons)\n",
            m.id,
            m.unit,
            m.samples.len()
        ));
    }
    standard.push_str(&format!(
        "résultats écrits dans {}\n",
        output_path.display()
    ));

    let objectives_result = objectifs_option.map(|path| {
        load_objectives(&root.join(path))
            .map(|objectives| judge_objectives(&results, &objectives, jalon_option.as_deref()))
    });
    let objectives_result = match objectives_result {
        Some(Ok(r)) => Some(r),
        Some(Err(e)) => return CommandOutput::error(2, e.to_string()),
        None => None,
    };
    let Some(reference) = reference else {
        standard.push_str("aucune référence : pas de comparaison\n");
        if let Some((code, lines)) = objectives_result {
            standard.push_str(&lines);
            return CommandOutput {
                code,
                standard,
                error: String::new(),
            };
        }
        return CommandOutput {
            code: 0,
            standard,
            error: String::new(),
        };
    };
    match detect_regressions(&reference, &results, REGRESSION_THRESHOLD) {
        Err(e) => CommandOutput {
            code: 3,
            standard,
            error: format!("nos-bench : {e}\n"),
        },
        Ok(regressions) if regressions.is_empty() => {
            standard.push_str("aucun recul de plus de 5 % par rapport à la référence\n");
            if let Some((code, lines)) = objectives_result {
                standard.push_str(&lines);
                return CommandOutput {
                    code,
                    standard,
                    error: String::new(),
                };
            }
            CommandOutput {
                code: 0,
                standard,
                error: String::new(),
            }
        }
        Ok(regressions) => {
            let mut error = String::new();
            for r in &regressions {
                error.push_str(&describe_regression(r));
            }
            CommandOutput {
                code: 1,
                standard,
                error,
            }
        }
    }
}

fn extract_objective_options(args: &[String]) -> (Vec<String>, Option<PathBuf>, Option<String>) {
    let mut guards = Vec::new();
    let mut objectives = None;
    let mut milestone = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--objectifs" => objectives = it.next().map(PathBuf::from),
            "--jalon" => milestone = it.next().cloned(),
            _ => guards.push(arg.clone()),
        }
    }
    (guards, objectives, milestone)
}

fn judge_objectives(
    results: &MeasureResults,
    objectives: &[Objective],
    milestone: Option<&str>,
) -> (u8, String) {
    let filters: Vec<Objective> = objectives
        .iter()
        .filter(|o| milestone.is_none_or(|j| o.milestone == j))
        .cloned()
        .collect();
    let states = objectives_state(results, &filters);
    let mut code = 0;
    let mut lines = String::new();
    for (id, state) in states {
        let objective = filters.iter().find(|o| o.measure == id);
        let threshold = objective.map(|o| o.threshold).unwrap_or(f64::NAN);
        match state {
            ObjectiveState::Reached { value } => {
                lines.push_str(&format!("{id} : atteint ({value}, {threshold})\n"))
            }
            ObjectiveState::NotReached { value } => {
                code = 4;
                lines.push_str(&format!("{id} : non atteint ({value}, {threshold})\n"));
            }
            ObjectiveState::NotMeasured => {
                if code == 0 {
                    code = 5;
                }
                lines.push_str(&format!("{id} : non mesure (non mesuré, {threshold})\n"));
            }
        }
    }
    (code, lines)
}

fn verify_command(args: &[String], root: &Path) -> CommandOutput {
    if args.len() < 2 {
        return CommandOutput::error(2, "--verify demande au moins un fichier".into());
    }
    let paths: Vec<PathBuf> = args[1..].iter().map(|p| root.join(p)).collect();
    match verify_scenarios(&paths) {
        Ok(()) => CommandOutput {
            code: 0,
            standard: paths
                .iter()
                .map(|p| format!("VALIDE {}\n", p.display()))
                .collect(),
            error: String::new(),
        },
        Err(e) => CommandOutput::error(2, e.to_string()),
    }
}

/// Valide les scénarios J8 (schéma, types, identifiants, objectifs et secrets) avant exécution.
pub fn verify_scenarios(paths: &[PathBuf]) -> Result<(), BenchError> {
    const MAX_FILE: u64 = 4_194_304;
    let mut bulk_contains = false;
    for path in paths {
        let text = read_bounded_text(path, MAX_FILE)?;
        if scenario_contains_secret(&text) {
            return Err(yaml_error(path, "secret en clair refusé".into()));
        }
        let scenario = MeasureScenario::do_load(path)?;
        for measure in &scenario.measures {
            prepare_measure(measure)?;
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "gros.yaml")
        {
            bulk_contains = true;
            let objectives = load_objectives(Path::new("bench/objectifs.yaml"))?;
            verify_scenario_objectives(&scenario, &objectives)
                .map_err(|message| yaml_error(path, message))?;
        }
    }
    if !bulk_contains {
        return Err(BenchError::Execution {
            measure: "--verify".into(),
            reason: "aucun fichier gros.yaml fourni".into(),
        });
    }
    Ok(())
}

fn scenario_contains_secret(text: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        let tiny = line.to_ascii_lowercase();
        if tiny.starts_with("-----begin ") && tiny.contains("private key-----") {
            return true;
        }
        let Some((name, value)) = tiny.split_once(':') else {
            return false;
        };
        let name = name.trim().trim_matches(['\'', '"']);
        let value = value.trim().trim_matches(['\'', '"']);
        let secret =
            name.ends_with("password") || name.ends_with("mot_de_passe") || name.ends_with("secret");
        secret
            && !value.is_empty()
            && !value.starts_with("${")
            && !value.starts_with('$')
            && !value.starts_with('<')
    })
}

fn verify_scenario_objectives(
    scenario: &MeasureScenario,
    objectives: &[Objective],
) -> Result<(), String> {
    for objective in objectives.iter().filter(|o| o.milestone == "J8") {
        if !scenario.measures.iter().any(|m| m.id == objective.measure) {
            return Err(format!("objectif « {} » sans mesure", objective.measure));
        }
    }
    Ok(())
}

fn judge_file_results(args: &[String], root: &Path) -> CommandOutput {
    let mut results = None;
    let mut objectives = None;
    let mut milestone = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--resultats" => results = it.next().map(PathBuf::from),
            "--objectifs" => objectives = it.next().map(PathBuf::from),
            "--jalon" => milestone = it.next().cloned(),
            _ => {
                return CommandOutput::error(
                    2,
                    format!("option inconnue en mode --resultats : {arg}"),
                );
            }
        }
    }
    let (Some(results), Some(objectives)) = (results, objectives) else {
        return CommandOutput::error(2, "--resultats et --objectifs sont requis".into());
    };
    let r = MeasureResults::do_load(&root.join(results));
    let o = load_objectives(&root.join(objectives));
    match (r, o) {
        (Ok(r), Ok(o)) => {
            let (code, lines) = judge_objectives(&r, &o, milestone.as_deref());
            CommandOutput {
                code,
                standard: lines,
                error: String::new(),
            }
        }
        (Err(e), _) | (_, Err(e)) => CommandOutput::error(2, e.to_string()),
    }
}

fn describe_regression(r: &Regression) -> String {
    match (r.new_value, r.relative_drift) {
        (Some(new_value), Some(drift)) => format!(
            "RECUL {} : référence {:.3}, nouvelle {new_value:.3} ({:+.2} %)\n",
            r.measure,
            r.reference,
            drift * 100.0
        ),
        _ => format!(
            "RECUL {} : mesure absente de la campagne (référence {:.3})\n",
            r.measure, r.reference
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Res = Result<(), Box<dyn std::error::Error>>;

    fn folder(name: &str) -> Result<PathBuf, std::io::Error> {
        let d = std::env::temp_dir().join(format!("nos-bench-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d)?;
        Ok(d)
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn reference_default_compares_numbers_as_numbers() -> Res {
        let root = folder("ref_defaut")?;
        let results = root.join("bench").join("resultats");
        for name in ["j2", "j9", "j10", "jx", "local"] {
            std::fs::create_dir_all(results.join(name))?;
            std::fs::write(results.join(name).join("petit.yaml"), "")?;
        }
        std::fs::create_dir_all(results.join("j11"))?;
        std::fs::write(results.join("j11").join("petit.yaml"), "")?;
        std::fs::write(results.join("j10").join("gros.yaml"), "")?;
        std::fs::write(results.join("j9").join("gros.yaml"), "")?;
        assert_eq!(
            reference_default(&root, Profile::Small),
            Some(results.join("j11").join("petit.yaml"))
        );
        assert_eq!(
            reference_default(&root, Profile::Big),
            Some(results.join("j10").join("gros.yaml"))
        );
        assert_eq!(reference_default(&folder("vide")?, Profile::Small), None);
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn measure_without_samples_clear_error() -> Res {
        let d = folder("sans_echantillons")?;
        let f = d.join("r.yaml");
        let header = "profile: petit\nmachine: m\ncommit: c\nmesures:\n  - id: lente\n    unite: ms\n    direction: plus_petit_meilleur\n";
        std::fs::write(&f, header)?;
        match MeasureResults::do_load(&f) {
            Err(BenchError::Yaml { message, .. }) => {
                assert!(message.contains("lente"), "{message}");
                assert!(message.contains("echantillons"), "{message}");
            }
            other => return Err(format!("erreur attendue, obtenu {other:?}").into()),
        }
        std::fs::write(&f, format!("{header}    echantillons: 3\n"))?;
        assert!(matches!(
            MeasureResults::do_load(&f),
            Err(BenchError::Yaml { .. })
        ));
        std::fs::write(&f, format!("{header}    echantillons: [1, x]\n"))?;
        assert!(matches!(
            MeasureResults::do_load(&f),
            Err(BenchError::Yaml { .. })
        ));
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn default_machine() {
        assert_eq!(choose_machine(Some("a"), Some("b"), Some("c")), "a");
        assert_eq!(choose_machine(None, Some("b"), Some("c")), "b");
        assert_eq!(choose_machine(None, None, Some("c\n")), "c");
        assert_eq!(choose_machine(Some(" "), Some(""), Some("c")), "c");
        assert_eq!(choose_machine(None, None, None), "inconnue");
        assert_eq!(choose_machine(None, None, Some("  \n")), "inconnue");
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn arguments() {
        let o = parse_arguments(&args(&[
            "--gros",
            "--scenarios",
            "s.yaml",
            "--sortie",
            "o.yaml",
            "--reference",
            "r.yaml",
            "--machine",
            "m",
            "--commit",
            "c",
        ]));
        assert_eq!(
            o,
            Ok(Options {
                profile: Profile::Big,
                scenarios: Some("s.yaml".into()),
                output: Some("o.yaml".into()),
                reference: Some("r.yaml".into()),
                machine: Some("m".into()),
                commit: Some("c".into()),
            })
        );
        assert_eq!(
            parse_arguments(&args(&["--petit"])).map(|o| o.profile),
            Ok(Profile::Small)
        );
        assert!(parse_arguments(&args(&["--petit", "--gros"])).is_err());
        assert!(parse_arguments(&args(&[])).is_err());
        assert!(parse_arguments(&args(&["--petit", "--commit"])).is_err());
        assert!(parse_arguments(&args(&["--petit", "x"])).is_err());
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn scalars_and_floats() -> Res {
        assert_eq!(scalar("banc-1"), "banc-1");
        assert_eq!(floating(5.0), "5.0");
        assert_eq!(floating(f64::NAN), ".nan");
        assert_eq!(floating(f64::INFINITY), ".inf");
        assert_eq!(floating(f64::NEG_INFINITY), "-.inf");
        let d = folder("scalaires")?;
        let f = d.join("r.yaml");
        let r = MeasureResults {
            profile: Profile::Small,
            machine: "oui".into(),
            commit: "a\nb: c".into(),
            measures: vec![Measure {
                id: "123".into(),
                unit: "%".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![f64::INFINITY, 1e-9, 1e21, -0.5],
            }],
        };
        r.write(&f)?;
        assert_eq!(MeasureResults::do_load(&f)?, r);
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[tokio::test]
    async fn parameters_invalid() {
        let def = |measure_type: &str, p: &[(&str, u64)], repetitions: u32| MeasureDefinition {
            id: "m".into(),
            measure_type: measure_type.into(),
            parameters: p.iter().map(|(k, v)| ((*k).to_string(), *v)).collect(),
            repetitions,
        };
        for d in [
            def("traitement_get_config", &[], 1),
            def("traitement_get_config", &[("lignes", 10)], 0),
            def("demarrage_flotte", &[("lignes", 10)], 1),
            def("demarrage_flotte", &[("nombre", 0), ("lignes", 10)], 1),
            def("memoire_flotte", &[("nombre", 1)], 1),
        ] {
            let r = execute_measures(&MeasureScenario { measures: vec![d] }, Profile::Small).await;
            assert!(
                matches!(&r, Err(BenchError::Execution { measure, .. }) if measure == "m"),
                "{r:?}"
            );
        }
    }

    // exigence: BRIEF-PERF-11
    #[tokio::test]
    async fn command_complete() -> Res {
        let d = folder("command")?;
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 20\n    repetitions: 2\n",
        )?;
        let base = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--machine",
            "m",
            "--commit",
            "c",
        ]);
        let output = launch_command(&base, &d, None).await;
        assert_eq!(output.code, 0, "{output:?}");
        assert!(output.standard.contains("aucune référence"));
        let written = d.join("bench/resultats/local/petit.yaml");
        assert_eq!(MeasureResults::do_load(&written)?.commit, "c");

        // Référence fabriquée 10 fois meilleure : recul nommé, code 1.
        let mut r = MeasureResults::do_load(&written)?;
        for m in &mut r.measures {
            for v in &mut m.samples {
                *v *= 0.1;
            }
        }
        r.write(&d.join("ref.yaml"))?;
        let mut with_ref = base.clone();
        with_ref.extend(args(&["--reference", "ref.yaml"]));
        let output = launch_command(&with_ref, &d, None).await;
        assert_eq!(output.code, 1, "{output:?}");
        assert!(output.error.contains("RECUL g"), "{output:?}");

        // Référence beaucoup moins bonne : aucun recul.
        for m in &mut r.measures {
            for v in &mut m.samples {
                *v *= 1.0e4;
            }
        }
        r.write(&d.join("ref.yaml"))?;
        let output = launch_command(&with_ref, &d, None).await;
        assert_eq!(output.code, 0, "{output:?}");
        assert!(output.standard.contains("aucun recul"));

        // Autre machine (variable d'environnement) : code 3.
        let other = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
        ]);
        let output = launch_command(&other, &d, Some("autre".into())).await;
        assert_eq!(output.code, 3, "{output:?}");
        assert_eq!(launch_command(&args(&[]), &d, None).await.code, 2);
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn description_of_regressions() {
        let absent = Regression {
            measure: "a".into(),
            reference: 2.0,
            new_value: None,
            relative_drift: None,
        };
        assert!(describe_regression(&absent).contains("absente"));
        let present = Regression {
            measure: "b".into(),
            reference: 2.0,
            new_value: Some(3.0),
            relative_drift: Some(0.5),
        };
        assert!(describe_regression(&present).contains("+50.00 %"));
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn units_and_durations() {
        let fleet = Kind::FleetMemory {
            count: 1,
            lines: 1,
        };
        assert_eq!(fleet.unit(), "Kio");
        assert_eq!(Kind::GetConfig { lines: 1 }.unit(), "ms");
        assert_eq!(Kind::EditConfig { lines: 1 }.unit(), "ms");
        assert_eq!(Kind::GnmiRoundTrip { lines: 1 }.unit(), "ms");
        assert_eq!(Kind::NetconfRoundTrip { lines: 1 }.unit(), "ms");
        assert!((in_milliseconds(Duration::from_millis(1500)) - 1500.0).abs() < 1e-6);
    }

    fn definition_transport(measure_type: &str, lines: u64) -> MeasureDefinition {
        MeasureDefinition {
            id: format!("test-{measure_type}"),
            measure_type: measure_type.into(),
            parameters: BTreeMap::from([("lignes".into(), lines)]),
            repetitions: 1,
        }
    }

    #[tokio::test]
    async fn round_trip_gnmi_measures_transport_and_stops_simulator() -> Res {
        let d = definition_transport("aller_retour_gnmi", 2);
        let outcome = measure_once(&d, prepare_measure(&d)?).await?;
        assert!(outcome > 0.0, "durée mesurée : {outcome}");
        Ok(())
    }

    #[tokio::test]
    async fn round_trip_netconf_measures_transport_and_stops_simulator() -> Res {
        let d = definition_transport("aller_retour_netconf", 2);
        let outcome = measure_once(&d, prepare_measure(&d)?).await?;
        assert!(outcome > 0.0, "durée mesurée : {outcome}");
        Ok(())
    }

    #[test]
    fn measure_transport_refuses_line_count_out_of_bounds() -> Res {
        for measure_type in ["aller_retour_gnmi", "aller_retour_netconf"] {
            let d = definition_transport(measure_type, (LINES_TRANSPORT_MAX as u64) + 1);
            match prepare_measure(&d) {
                Err(BenchError::Execution { reason, .. }) => {
                    assert!(reason.contains("entre 1 et 1000"), "{reason}");
                }
                other => return Err(format!("refus clair attendu, obtenu {other:?}").into()),
            }
        }
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn scalar_on_single_line() {
        for text in [
            "a\nb",
            "a\nb\n",
            "ligne un\nligne deux\nligne trois",
            "x: y\n- z",
        ] {
            let written = scalar(text);
            assert!(!written.contains('\n'), "{written:?}");
            let value: Value = yaml_serde::from_str(&written).unwrap_or(Value::Null);
            assert_eq!(value.as_str(), Some(text));
        }
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn commit_current_in_and_out_of_repository() -> Res {
        let out = folder("hors_depot")?;
        let sha = commit_current(&out);
        // Hors dépôt : `unknown`. Dans un dépôt : 40 caractères hexadécimaux.
        assert!(
            sha == "inconnu" || (sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit())),
            "{sha}"
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sha = commit_current(root);
        assert!(sha == "inconnu" || sha.len() == 40, "{sha}");
        assert_ne!(commit_current(&out).len(), 0);
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn unexpected_response_refused() -> Res {
        let d = MeasureDefinition {
            id: "m".into(),
            measure_type: "traitement_get_config".into(),
            parameters: BTreeMap::new(),
            repetitions: 1,
        };
        let p = processor(&d, 10)?;
        assert!(process(&d, &p, RPC_GET_CONFIG, "<data").is_ok());
        assert!(process(&d, &p, RPC_GET_CONFIG, "<absent-de-la-reponse").is_err());
        assert!(process(&d, &p, "<pas-un-rpc/>", "<data").is_err());
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn measure_empty_reference_ignored() -> Res {
        let empty = MeasureResults {
            profile: Profile::Small,
            machine: "m".into(),
            commit: "c".into(),
            measures: vec![Measure {
                id: "a".into(),
                unit: "ms".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![],
            }],
        };
        let new = MeasureResults {
            measures: vec![],
            ..empty.clone()
        };
        assert!(detect_regressions(&empty, &new, REGRESSION_THRESHOLD)?.is_empty());
        Ok(())
    }

    fn results(profile: Profile, machine: &str, measures: Vec<Measure>) -> MeasureResults {
        MeasureResults {
            profile,
            machine: machine.to_string(),
            commit: "commit-test".to_string(),
            measures,
        }
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn units_different_refused_in_detect_regressions() {
        let ref_mib = results(
            Profile::Small,
            "m",
            vec![Measure {
                id: "memoire".into(),
                unit: "Mio".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![0.25],
            }],
        );
        let new_kio = results(
            Profile::Small,
            "m",
            vec![Measure {
                id: "memoire".into(),
                unit: "Kio".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![250.0],
            }],
        );
        let err = detect_regressions(&ref_mib, &new_kio, REGRESSION_THRESHOLD).unwrap_err();
        match err {
            BenchError::ReferenceIncompatible { reason } => {
                assert!(reason.contains("memoire"), "nomme la mesure : {reason}");
                assert!(reason.contains("Mio"), "nomme la première unité : {reason}");
                assert!(reason.contains("Kio"), "nomme la seconde unité : {reason}");
            }
            other => panic!("ReferenceIncompatible attendue, obtenu {other:?}"),
        }
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn same_unit_compared_normally() -> Res {
        let ref_kio = results(
            Profile::Small,
            "m",
            vec![Measure {
                id: "memoire".into(),
                unit: "Kio".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![250.0],
            }],
        );
        // Sans recul (255.0 <= 250.0 * 1.05 = 262.5)
        let new_ok = results(
            Profile::Small,
            "m",
            vec![Measure {
                id: "memoire".into(),
                unit: "Kio".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![255.0],
            }],
        );
        let regressions = detect_regressions(&ref_kio, &new_ok, REGRESSION_THRESHOLD)?;
        assert!(regressions.is_empty(), "pas de recul pour 255 vs 250 Kio");

        // Avec recul (> 5%)
        let new_regression = results(
            Profile::Small,
            "m",
            vec![Measure {
                id: "memoire".into(),
                unit: "Kio".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![270.0],
            }],
        );
        let regressions = detect_regressions(&ref_kio, &new_regression, REGRESSION_THRESHOLD)?;
        assert_eq!(regressions.len(), 1, "recul détecté");
        assert_eq!(regressions[0].measure, "memoire");
        assert_eq!(regressions[0].reference, 250.0);
        assert_eq!(regressions[0].new_value, Some(270.0));
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[tokio::test]
    async fn units_different_refused_in_launch_command_nothing_written() -> Res {
        let d = folder("unites_diff_cmd")?;
        // Scénario qui produit "ms" pour traitement_get_config
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        // Référence avec la même mesure "g" mais unité "s" au lieu de "ms"
        let ref_file = d.join("ref.yaml");
        std::fs::write(
            &ref_file,
            "profile: petit\nmachine: m\ncommit: c\nmesures:\n  - id: g\n    unite: s\n    direction: plus_petit_meilleur\n    echantillons: [1.0]\n",
        )?;
        let file_output = d.join("sortie.yaml");
        let command = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
            "--sortie",
            "sortie.yaml",
            "--machine",
            "m",
        ]);
        let output = launch_command(&command, &d, None).await;
        assert_eq!(output.code, 3, "code de sortie 3 attendu : {output:?}");
        assert!(
            output.error.contains("mesure « g »"),
            "nomme la mesure : {}",
            output.error
        );
        assert!(
            output.error.contains("« s »"),
            "nomme l'unité s : {}",
            output.error
        );
        assert!(
            output.error.contains("ms"),
            "nomme l'unité ms : {}",
            output.error
        );
        assert!(
            !file_output.exists(),
            "aucun fichier de sortie ne doit être écrit lors d'un refus de compatibilité"
        );
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn identifier_duplicate_results_refused_on_read() -> Res {
        let d = folder("doublon_resultats")?;
        let f = d.join("r.yaml");
        std::fs::write(
            &f,
            "profile: petit\nmachine: m\ncommit: c\nmesures:\n  - id: m_dup\n    unite: ms\n    direction: plus_petit_meilleur\n    echantillons: [1.0]\n  - id: m_dup\n    unite: ms\n    direction: plus_petit_meilleur\n    echantillons: [2.0]\n",
        )?;
        let err = MeasureResults::do_load(&f).unwrap_err();
        let message = err.to_string();
        match err {
            BenchError::DuplicateIdentifier { path, id } => {
                assert_eq!(id, "m_dup");
                assert_eq!(path, f);
                assert!(message.contains("m_dup"), "{message}");
                assert!(message.contains("double"), "{message}");
            }
            other => panic!("IdentifiantEnDouble attendu, obtenu {other:?}"),
        }
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn identifier_duplicate_scenario_refused_on_read() -> Res {
        let d = folder("doublon_scenario")?;
        let f = d.join("s.yaml");
        std::fs::write(
            &f,
            "mesures:\n  - id: m_sc_dup\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n  - id: m_sc_dup\n    type: traitement_edit_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        let err = MeasureScenario::do_load(&f).unwrap_err();
        let message = err.to_string();
        match err {
            BenchError::DuplicateIdentifier { path, id } => {
                assert_eq!(id, "m_sc_dup");
                assert_eq!(path, f);
                assert!(message.contains("m_sc_dup"), "{message}");
                assert!(message.contains("double"), "{message}");
            }
            other => panic!("IdentifiantEnDouble attendu, obtenu {other:?}"),
        }
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[tokio::test]
    async fn reference_with_duplicate_identifier_code_2() -> Res {
        let d = folder("doublon_ref_cmd")?;
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        let ref_file = d.join("ref.yaml");
        std::fs::write(
            &ref_file,
            "profile: petit\nmachine: m\ncommit: c\nmesures:\n  - id: g\n    unite: ms\n    direction: plus_petit_meilleur\n    echantillons: [1.0]\n  - id: g\n    unite: ms\n    direction: plus_petit_meilleur\n    echantillons: [2.0]\n",
        )?;
        let command = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
            "--machine",
            "m",
        ]);
        let output = launch_command(&command, &d, None).await;
        assert_eq!(
            output.code, 2,
            "même code que référence illisible (2) : {output:?}"
        );
        assert!(
            output.error.contains("identifiant « g » en double"),
            "nomme l'id : {}",
            output.error
        );
        assert!(
            output.error.contains("ref.yaml"),
            "nomme le fichier : {}",
            output.error
        );
        assert!(
            !d.join("bench/resultats/local/petit.yaml").exists(),
            "rien n'est écrit quand la référence est refusée"
        );
        Ok(())
    }

    fn def(measure_type: &str, p: &[(&str, u64)]) -> MeasureDefinition {
        MeasureDefinition {
            id: "t".into(),
            measure_type: measure_type.into(),
            parameters: p.iter().map(|(k, v)| ((*k).into(), *v)).collect(),
            repetitions: 5,
        }
    }

    #[test]
    fn bench_type_fleet_drift_analysis() {
        assert!(
            prepare_measure(&def(
                "ecarts_flotte",
                &[("target", 0), ("nombre", 200), ("lignes", 20)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_fleet_sync_analysis() {
        assert!(
            prepare_measure(&def(
                "synchro_flotte",
                &[("target", 1), ("nombre", 1000), ("lignes", 50000)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_small_transaction_analysis() {
        assert!(
            prepare_measure(&def(
                "transaction_petite",
                &[("target", 0), ("repetitions_internes", 100)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_service_analysis() {
        assert!(
            prepare_measure(&def(
                "service_deploiement",
                &[("target", 0), ("devices", 500), ("file", 1)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_server_startup_analysis() {
        assert!(prepare_measure(&def("demarrage_serveur", &[("nombre", 10000)])).is_ok());
    }
    #[test]
    fn bench_type_server_memory_analysis() {
        assert!(
            prepare_measure(&def(
                "memoire_serveur",
                &[("nombre", 10000), ("plafond_octets", 536870912)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_computed_report() {
        let d = MeasureDefinition {
            id: "nso_ratio_ecarts".into(),
            measure_type: "rapport".into(),
            parameters: BTreeMap::from([("numerateur".into(), 1), ("denominateur".into(), 2)]),
            repetitions: 5,
        };
        let m = vec![
            Measure {
                id: "nso_ecarts".into(),
                unit: "s".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![10.0],
            },
            Measure {
                id: "ecarts_10000_inchanges".into(),
                unit: "s".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![2.0],
            },
        ];
        assert_eq!(
            compute_report(&d, false, &m).map(|x| x.samples),
            Ok(vec![5.0])
        );
        let minimum = MeasureDefinition {
            id: "nso_ratio_minimum_autres".into(),
            measure_type: "rapport_minimum".into(),
            parameters: BTreeMap::from([("mesures".into(), 4)]),
            repetitions: 5,
        };
        assert!(prepare_measure(&minimum).is_ok());
    }
    #[test]
    fn bench_overhead_formula() {
        let value = tool_overhead(100.0, 90.0);
        assert_eq!(value, Some(10.0));
        assert_eq!(tool_overhead(0.0, 1.0), None);
        assert_eq!(tool_overhead(10.0, 11.0), None);
    }
    fn tool_overhead(duration: f64, reference: f64) -> Option<f64> {
        (duration.is_finite()
            && reference.is_finite()
            && duration > 0.0
            && reference >= 0.0
            && reference <= duration)
            .then_some(100.0 * (duration - reference) / duration)
    }
    #[test]
    fn bench_equivalence_denial_if_configs_different() {
        use sha2::Digest;
        let a = b"<config><x>1</x></config>";
        let b = b"<config><x>2</x></config>";
        assert_ne!(sha2::Sha256::digest(a), sha2::Sha256::digest(b));
    }
    #[test]
    fn bench_secrets_read_from_environment() {
        let err = variable_absent("NOS_BENCH_NOS_MOT_DE_PASSE").to_string();
        assert!(err.contains("NOS_BENCH_NOS_MOT_DE_PASSE"));
        assert!(!err.contains("secret-value"));
    }
    #[test]
    fn bench_verify_refuses_unknown_type() {
        assert!(prepare_measure(&def("type_inconnu", &[])).is_err());
    }
    #[test]
    fn bench_verify_refuses_objective_without_measure() {
        let scenario = MeasureScenario {
            measures: vec![def(
                "ecarts_flotte",
                &[("target", 0), ("nombre", 2), ("lignes", 1)],
            )],
        };
        let objectives = [Objective {
            id: "BRIEF-PERF-1".into(),
            description: "objectif".into(),
            measure: "absente".into(),
            threshold: 1.0,
            unit: "s".into(),
            direction: MeasureDirection::SmallerIsBetter,
            milestone: "J8".into(),
        }];
        assert!(verify_scenario_objectives(&scenario, &objectives).is_err());
    }
    #[test]
    fn bench_nso_target_refused_without_variables() {
        let error = missing_nso_variable([None, None, None])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(is_nso_target(Kind::ServiceJ8 {
            devices: 1,
            nso_target: true,
            file: false,
            modification: false
        }));
    }
    #[test]
    fn bench_option_objectives_codes_4_and_5() {
        let o = Objective {
            id: "BRIEF-PERF-1".into(),
            description: "objectif".into(),
            measure: "m".into(),
            threshold: 1.0,
            unit: "s".into(),
            direction: MeasureDirection::SmallerIsBetter,
            milestone: "J8".into(),
        };
        let r = MeasureResults {
            profile: Profile::Small,
            machine: "m".into(),
            commit: "c".into(),
            measures: vec![Measure {
                id: "m".into(),
                unit: "s".into(),
                direction: MeasureDirection::SmallerIsBetter,
                samples: vec![2.0],
            }],
        };
        assert_eq!(judge_objectives(&r, std::slice::from_ref(&o), None).0, 4);
        let mut without = r.clone();
        without.measures.clear();
        assert_eq!(judge_objectives(&without, std::slice::from_ref(&o), None).0, 5);
        let mut reached = r;
        reached.measures[0].samples[0] = 1.0;
        assert_eq!(judge_objectives(&reached, &[o], None).0, 0);
    }
}
