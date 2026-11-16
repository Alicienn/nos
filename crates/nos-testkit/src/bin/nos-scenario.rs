//! Replays the scenarios end to end.
//!
//! ```text
//! nos-scenario [--verify] [--rapport <fichier.yaml>] [--captures <dossier>]
//!              [--filtre banc|autonome] [--binaires <dossier>] <chemin>...
//! ```
//!
//! `<path>` is a scenario file or a folder (files `*.yaml`, non-recursive, in
//! alphabetical order). With `--verify`, the scenarios are only read and
//! checked: no network or environment access. Otherwise they are
//! played: one line per scenario on standard output, `OK <name>` or `ECHEC <name> étape <étape> : <reason>`.
//!
//! The captures of a scenario go into `<folder>/<name>/` (default: `target/nos-scenario/<name>/`). `--report`
//! writes a YAML file: a list of reports, one per scenario
//! played. The `nos-*` binaries of the action `program` are looked up
//! in `--binaries`, otherwise in the folder of this binary.
//!
//! Exit codes: 0 everything succeeded, 1 a wait is not satisfied, 2 a file
//! is invalid (or the arguments), 3 a runtime error. The highest code wins.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::scenario::{
    ScenarioError, OptionsExecution, Problem, ScenarioReport, Scenario, StepStatus, exit_code,
};

const USAGE: &str = "usage : nos-scenario [--verify] [--rapport <fichier.yaml>] \
[--captures <dossier>] [--filtre banc|autonome] [--binaires <dossier>] <chemin>...";

/// Default folder for captures.
const DEFAULT_CAPTURES: &str = "target/nos-scenario";

/// Guarded scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filter {
    /// Only those that need the bench (`bench: true`).
    Bench,
    /// Only the others.
    Autonomous,
}

/// Command-line arguments.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    verify: bool,
    report: Option<PathBuf>,
    captures: Option<PathBuf>,
    filter: Option<Filter>,
    binaries: Option<PathBuf>,
    paths: Vec<PathBuf>,
}

fn parse_arguments(args: &[String]) -> Result<Arguments, String> {
    let mut a = Arguments {
        verify: false,
        report: None,
        captures: None,
        filter: None,
        binaries: None,
        paths: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(option) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} attend une valeur"))
        };
        match option.as_str() {
            "--verify" => a.verify = true,
            "--rapport" => a.report = Some(value("--rapport")?.into()),
            "--captures" => a.captures = Some(value("--captures")?.into()),
            "--binaires" => a.binaries = Some(value("--binaires")?.into()),
            "--filtre" => {
                a.filter = Some(match value("--filtre")?.as_str() {
                    "banc" => Filter::Bench,
                    "autonome" => Filter::Autonomous,
                    other => return Err(format!("filtre inconnu : {other} (banc ou autonome)")),
                });
            }
            other if other.starts_with("--") => return Err(format!("option inconnue : {other}")),
            path => a.paths.push(PathBuf::from(path)),
        }
    }
    if a.paths.is_empty() {
        return Err("au moins un chemin de scénario est attendu".to_string());
    }
    Ok(a)
}

/// The scenario files designated by `path`: itself, or the `*.yaml` of the folder.
fn files_of(path: &Path) -> Result<Vec<PathBuf>, ScenarioError> {
    if !path.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let reading = |e: std::io::Error| ScenarioError::Read {
        path: path.to_path_buf(),
        reason: e.to_string(),
    };
    let mut files = Vec::new();
    for entry in std::fs::read_dir(path).map_err(reading)? {
        let file = entry.map_err(reading)?.path();
        if file.is_file() && file.extension().is_some_and(|e| e == "yaml") {
            files.push(file);
        }
    }
    files.sort();
    Ok(files)
}

fn guard(filter: Option<Filter>, scenario: &Scenario) -> bool {
    match filter {
        None => true,
        Some(Filter::Bench) => scenario.bench,
        Some(Filter::Autonomous) => !scenario.bench,
    }
}

fn display_problems(file: &Path, problems: &[Problem]) {
    for problem in problems {
        match &problem.step {
            Some(step) => eprintln!(
                "{} : étape {step} : {}",
                file.display(),
                problem.message
            ),
            None => eprintln!("{} : {}", file.display(), problem.message),
        }
    }
}

fn display_error(file: &Path, error: &ScenarioError) {
    match error {
        ScenarioError::Invalid { problems, .. } => display_problems(file, problems),
        ScenarioError::Yaml { message, .. } => {
            eprintln!("{} : YAML invalide : {message}", file.display());
        }
        other => eprintln!("{} : {other}", file.display()),
    }
}

/// One line per scenario played.
fn display_report(report: &ScenarioReport) {
    if report.succeeded {
        println!("OK {}", report.name);
        return;
    }
    let failure = report.steps.iter().find_map(|e| match &e.status {
        StepStatus::Unsuccessful(reason) => Some((e.name.as_str(), reason.as_str())),
        _ => None,
    });
    let (step, reason) = failure.unwrap_or(("?", "échec sans détail"));
    println!(
        "ECHEC {} étape {step} : {}",
        report.name,
        reason.replace('\n', " ")
    );
}

/// YAML list of reports: each report indented two spaces under a dash.
fn reports_in_yaml(reports: &[ScenarioReport]) -> String {
    if reports.is_empty() {
        return "[]\n".to_string();
    }
    let mut output = String::new();
    for report in reports {
        for (i, line) in report.to_yaml().lines().enumerate() {
            output.push_str(if i == 0 { "- " } else { "  " });
            output.push_str(line);
            output.push('\n');
        }
    }
    output
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arguments = match parse_arguments(&args) {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("nos-scenario : {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut results: Vec<Result<ScenarioReport, ScenarioError>> = Vec::new();
    let mut reports: Vec<ScenarioReport> = Vec::new();
    for path in &arguments.paths {
        let files = match files_of(path) {
            Ok(files) => files,
            Err(error) => {
                display_error(path, &error);
                results.push(Err(error));
                continue;
            }
        };
        for file in files {
            let scenario = match Scenario::do_load(&file) {
                Ok(scenario) => scenario,
                Err(error) => {
                    display_error(&file, &error);
                    results.push(Err(error));
                    continue;
                }
            };
            if !guard(arguments.filter, &scenario) {
                continue;
            }
            let problems = scenario.verify();
            if !problems.is_empty() {
                display_problems(&file, &problems);
                results.push(Err(ScenarioError::Invalid {
                    path: Some(file.clone()),
                    problems,
                }));
                continue;
            }
            if arguments.verify {
                println!("VALIDE {}", scenario.name);
                results.push(Ok(ScenarioReport {
                    name: scenario.name.clone(),
                    succeeded: true,
                    steps: Vec::new(),
                }));
                continue;
            }
            let mut options = OptionsExecution::from_environment();
            options.folder_captures = arguments
                .captures
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CAPTURES))
                .join(&scenario.name);
            options.folder_binaries = arguments.binaries.clone();
            match scenario.execute(&options).await {
                Ok(report) => {
                    display_report(&report);
                    reports.push(report.clone());
                    results.push(Ok(report));
                }
                Err(error) => {
                    eprintln!("ERREUR {} : {error}", scenario.name);
                    results.push(Err(error));
                }
            }
        }
    }
    let mut code = exit_code(&results);
    if let (Some(file), false) = (&arguments.report, arguments.verify)
        && let Err(e) = std::fs::write(file, reports_in_yaml(&reports))
    {
        eprintln!("écriture de {} impossible : {e}", file.display());
        code = code.max(3);
    }
    ExitCode::from(u8::try_from(code).unwrap_or(3))
}
