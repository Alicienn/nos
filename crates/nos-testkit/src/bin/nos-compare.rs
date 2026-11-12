//! Compare les résultats avec ceux de NSO.
//!
//! `nos-compare <capture A> <capture B> [--regles <fichier.yaml>] [--aspects config,echanges,plan]
//! [--rapport <fichier.yaml>]`
//!
//! Codes de sortie : 0 identique, 1 différences (hors ignorées), 2 erreur.

use std::path::Path;
use std::process::ExitCode;

use nos_testkit::comparaison::{Aspect, Capture, ReglesComparaison, comparer_captures};

const USAGE: &str = "usage : nos-compare <capture A> <capture B> [--regles <fichier.yaml>] \
[--aspects config,echanges,plan] [--rapport <fichier.yaml>]";

struct Arguments {
    a: String,
    b: String,
    regles: Option<String>,
    aspects: Vec<Aspect>,
    rapport: Option<String>,
}

fn lire_aspects(texte: &str) -> Result<Vec<Aspect>, String> {
    let mut aspects = Vec::new();
    for nom in texte.split(',') {
        let aspect = match nom.trim() {
            "config" => Aspect::Config,
            "echanges" => Aspect::Echanges,
            "plan" => Aspect::Plan,
            autre => return Err(format!("aspect inconnu : « {autre} »")),
        };
        if !aspects.contains(&aspect) {
            aspects.push(aspect);
        }
    }
    Ok(aspects)
}

fn lire_arguments(arguments: &[String]) -> Result<Arguments, String> {
    let mut positionnels: Vec<String> = Vec::new();
    let mut regles = None;
    let mut aspects = vec![Aspect::Config, Aspect::Echanges, Aspect::Plan];
    let mut rapport = None;
    let mut suivants = arguments.iter();
    while let Some(argument) = suivants.next() {
        let mut valeur = |option: &str| {
            suivants
                .next()
                .cloned()
                .ok_or_else(|| format!("{option} attend une valeur"))
        };
        match argument.as_str() {
            "--regles" => regles = Some(valeur("--regles")?),
            "--aspects" => aspects = lire_aspects(&valeur("--aspects")?)?,
            "--rapport" => rapport = Some(valeur("--rapport")?),
            option if option.starts_with("--") => {
                return Err(format!("option inconnue : {option}"));
            }
            _ => positionnels.push(argument.clone()),
        }
    }
    let mut dossiers = positionnels.into_iter();
    match (dossiers.next(), dossiers.next(), dossiers.next()) {
        (Some(a), Some(b), None) => Ok(Arguments {
            a,
            b,
            regles,
            aspects,
            rapport,
        }),
        _ => Err("deux dossiers de capture sont attendus".to_string()),
    }
}

fn executer(arguments: &[String]) -> Result<bool, String> {
    let arguments = lire_arguments(arguments)?;
    let regles = match &arguments.regles {
        Some(fichier) => {
            let texte = std::fs::read_to_string(fichier)
                .map_err(|e| format!("lecture de {fichier} impossible : {e}"))?;
            ReglesComparaison::depuis_yaml(&texte).map_err(|e| e.to_string())?
        }
        None => ReglesComparaison::default(),
    };
    let a = Capture::charger(Path::new(&arguments.a)).map_err(|e| e.to_string())?;
    let b = Capture::charger(Path::new(&arguments.b)).map_err(|e| e.to_string())?;
    let rapport = comparer_captures(&a, &b, &regles, &arguments.aspects);
    print!("{}", rapport.texte());
    // Les décisions qui justifient les règles appliquées sont rappelées dans le rapport.
    let appliquees: Vec<_> = regles
        .ignorer
        .iter()
        .filter(|r| {
            rapport
                .ignorees
                .iter()
                .any(|(_, raison)| *raison == r.raison)
        })
        .collect();
    if !appliquees.is_empty() {
        println!("Décisions des règles appliquées :");
        for regle in appliquees {
            println!(
                "  {} : {} -- décision : {}",
                regle.chemin, regle.raison, regle.decision
            );
        }
    }
    if let Some(fichier) = &arguments.rapport {
        std::fs::write(fichier, rapport.vers_yaml())
            .map_err(|e| format!("écriture de {fichier} impossible : {e}"))?;
    }
    Ok(rapport.est_identique())
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match executer(&arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(message) => {
            eprintln!("nos-compare : {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
