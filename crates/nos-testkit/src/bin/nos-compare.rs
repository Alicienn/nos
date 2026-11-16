//! Compare les résultats avec ceux de NSO.
//!
//! `nos-compare <capture A> <capture B> [--regles <fichier.yaml>] [--aspects config,echanges,plan]
//! [--rapport <fichier.yaml>]`
//!
//! Codes de sortie : 0 identique, 1 différences (hors ignorées), 2 erreur.

use std::path::Path;
use std::process::ExitCode;

use nos_testkit::comparison::{Aspect, Capture, ComparisonRules, compare_captures};

const USAGE: &str = "usage : nos-compare <capture A> <capture B> [--regles <fichier.yaml>] \
[--aspects config,echanges,plan] [--rapport <fichier.yaml>]";

struct Arguments {
    a: String,
    b: String,
    rules: Option<String>,
    aspects: Vec<Aspect>,
    report: Option<String>,
}

fn read_aspects(text: &str) -> Result<Vec<Aspect>, String> {
    let mut aspects = Vec::new();
    for name in text.split(',') {
        let aspect = match name.trim() {
            "config" => Aspect::Config,
            "echanges" => Aspect::Exchanges,
            "plan" => Aspect::Plan,
            other => return Err(format!("aspect inconnu : « {other} »")),
        };
        if !aspects.contains(&aspect) {
            aspects.push(aspect);
        }
    }
    Ok(aspects)
}

fn read_arguments(arguments: &[String]) -> Result<Arguments, String> {
    let mut positional: Vec<String> = Vec::new();
    let mut rules = None;
    let mut aspects = vec![Aspect::Config, Aspect::Exchanges, Aspect::Plan];
    let mut report = None;
    let mut next_items = arguments.iter();
    while let Some(argument) = next_items.next() {
        let mut value = |option: &str| {
            next_items
                .next()
                .cloned()
                .ok_or_else(|| format!("{option} attend une valeur"))
        };
        match argument.as_str() {
            "--regles" => rules = Some(value("--regles")?),
            "--aspects" => aspects = read_aspects(&value("--aspects")?)?,
            "--rapport" => report = Some(value("--rapport")?),
            option if option.starts_with("--") => {
                return Err(format!("option inconnue : {option}"));
            }
            _ => positional.push(argument.clone()),
        }
    }
    let mut folders = positional.into_iter();
    match (folders.next(), folders.next(), folders.next()) {
        (Some(a), Some(b), None) => Ok(Arguments {
            a,
            b,
            rules,
            aspects,
            report,
        }),
        _ => Err("deux dossiers de capture sont attendus".to_string()),
    }
}

fn execute(arguments: &[String]) -> Result<bool, String> {
    let arguments = read_arguments(arguments)?;
    let rules = match &arguments.rules {
        Some(file) => {
            let text = std::fs::read_to_string(file)
                .map_err(|e| format!("lecture de {file} impossible : {e}"))?;
            ComparisonRules::from_yaml(&text).map_err(|e| e.to_string())?
        }
        None => ComparisonRules::default(),
    };
    let a = Capture::do_load(Path::new(&arguments.a)).map_err(|e| e.to_string())?;
    let b = Capture::do_load(Path::new(&arguments.b)).map_err(|e| e.to_string())?;
    let report = compare_captures(&a, &b, &rules, &arguments.aspects);
    print!("{}", report.text());
    // Les décisions qui justifient les règles appliquées sont rappelées dans le rapport.
    let applied_all: Vec<_> = rules
        .ignore
        .iter()
        .filter(|r| {
            report
                .ignored_entries
                .iter()
                .any(|(_, reason)| *reason == r.reason)
        })
        .collect();
    if !applied_all.is_empty() {
        println!("Décisions des règles appliquées :");
        for rule in applied_all {
            println!(
                "  {} : {} -- décision : {}",
                rule.path, rule.reason, rule.decision
            );
        }
    }
    if let Some(file) = &arguments.report {
        std::fs::write(file, report.to_yaml())
            .map_err(|e| format!("écriture de {file} impossible : {e}"))?;
    }
    Ok(report.is_identical())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match execute(&arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("nos-compare : {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
