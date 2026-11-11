//! Rejoue les scénarios de bout en bout.
//!
//! ```text
//! nos-scenario [--verifier] [--rapport <fichier.yaml>] [--captures <dossier>]
//!              [--filtre banc|autonome] [--binaires <dossier>] <chemin>...
//! ```
//!
//! `<chemin>` est un fichier de scénario ou un dossier (fichiers `*.yaml`, non récursif, par
//! ordre alphabétique). Avec `--verifier`, les scénarios sont seulement lus et contrôlés :
//! aucun accès au réseau ni à l'environnement. Sinon ils sont joués : une ligne par
//! scénario sur la sortie standard, `OK <nom>` ou `ECHEC <nom> étape <étape> : <raison>`.
//!
//! Les captures d'un scénario vont dans `<dossier>/<nom>/` (défaut :
//! `target/nos-scenario/<nom>/`). `--rapport` écrit un fichier YAML : une liste de rapports,
//! un par scénario joué. Les binaires `nos-*` de l'action `programme` sont cherchés dans
//! `--binaires`, sinon dans le dossier de ce binaire.
//!
//! Codes de sortie : 0 tout a réussi, 1 une attente n'est pas satisfaite, 2 un fichier est
//! invalide (ou les arguments), 3 une erreur d'exécution. Le plus grand code l'emporte.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::scenario::{
    ErreurScenario, OptionsExecution, Probleme, RapportScenario, Scenario, StatutEtape, code_sortie,
};

const USAGE: &str = "usage : nos-scenario [--verifier] [--rapport <fichier.yaml>] \
[--captures <dossier>] [--filtre banc|autonome] [--binaires <dossier>] <chemin>...";

/// Dossier des captures par défaut.
const CAPTURES_DEFAUT: &str = "target/nos-scenario";

/// Scénarios gardés.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Filtre {
    /// Seulement ceux qui ont besoin du banc (`banc: true`).
    Banc,
    /// Seulement les autres.
    Autonome,
}

/// Arguments de la ligne de commande.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    verifier: bool,
    rapport: Option<PathBuf>,
    captures: Option<PathBuf>,
    filtre: Option<Filtre>,
    binaires: Option<PathBuf>,
    chemins: Vec<PathBuf>,
}

fn analyser_arguments(args: &[String]) -> Result<Arguments, String> {
    let mut a = Arguments {
        verifier: false,
        rapport: None,
        captures: None,
        filtre: None,
        binaires: None,
        chemins: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(option) = iter.next() {
        let mut valeur = |nom: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{nom} attend une valeur"))
        };
        match option.as_str() {
            "--verifier" => a.verifier = true,
            "--rapport" => a.rapport = Some(valeur("--rapport")?.into()),
            "--captures" => a.captures = Some(valeur("--captures")?.into()),
            "--binaires" => a.binaires = Some(valeur("--binaires")?.into()),
            "--filtre" => {
                a.filtre = Some(match valeur("--filtre")?.as_str() {
                    "banc" => Filtre::Banc,
                    "autonome" => Filtre::Autonome,
                    autre => return Err(format!("filtre inconnu : {autre} (banc ou autonome)")),
                });
            }
            autre if autre.starts_with("--") => return Err(format!("option inconnue : {autre}")),
            chemin => a.chemins.push(PathBuf::from(chemin)),
        }
    }
    if a.chemins.is_empty() {
        return Err("au moins un chemin de scénario est attendu".to_string());
    }
    Ok(a)
}

/// Les fichiers de scénario désignés par `chemin` : lui-même, ou les `*.yaml` du dossier.
fn fichiers_de(chemin: &Path) -> Result<Vec<PathBuf>, ErreurScenario> {
    if !chemin.is_dir() {
        return Ok(vec![chemin.to_path_buf()]);
    }
    let lecture = |e: std::io::Error| ErreurScenario::Lecture {
        chemin: chemin.to_path_buf(),
        raison: e.to_string(),
    };
    let mut fichiers = Vec::new();
    for entree in std::fs::read_dir(chemin).map_err(lecture)? {
        let fichier = entree.map_err(lecture)?.path();
        if fichier.is_file() && fichier.extension().is_some_and(|e| e == "yaml") {
            fichiers.push(fichier);
        }
    }
    fichiers.sort();
    Ok(fichiers)
}

fn garde(filtre: Option<Filtre>, scenario: &Scenario) -> bool {
    match filtre {
        None => true,
        Some(Filtre::Banc) => scenario.banc,
        Some(Filtre::Autonome) => !scenario.banc,
    }
}

fn afficher_problemes(fichier: &Path, problemes: &[Probleme]) {
    for probleme in problemes {
        match &probleme.etape {
            Some(etape) => eprintln!(
                "{} : étape {etape} : {}",
                fichier.display(),
                probleme.message
            ),
            None => eprintln!("{} : {}", fichier.display(), probleme.message),
        }
    }
}

fn afficher_erreur(fichier: &Path, erreur: &ErreurScenario) {
    match erreur {
        ErreurScenario::Invalide { problemes, .. } => afficher_problemes(fichier, problemes),
        ErreurScenario::Yaml { message, .. } => {
            eprintln!("{} : YAML invalide : {message}", fichier.display());
        }
        autre => eprintln!("{} : {autre}", fichier.display()),
    }
}

/// Une ligne par scénario joué.
fn afficher_rapport(rapport: &RapportScenario) {
    if rapport.reussi {
        println!("OK {}", rapport.nom);
        return;
    }
    let echec = rapport.etapes.iter().find_map(|e| match &e.statut {
        StatutEtape::Echouee(raison) => Some((e.nom.as_str(), raison.as_str())),
        _ => None,
    });
    let (etape, raison) = echec.unwrap_or(("?", "échec sans détail"));
    println!(
        "ECHEC {} étape {etape} : {}",
        rapport.nom,
        raison.replace('\n', " ")
    );
}

/// Liste YAML des rapports : chaque rapport décalé de deux espaces sous un tiret.
fn rapports_en_yaml(rapports: &[RapportScenario]) -> String {
    if rapports.is_empty() {
        return "[]\n".to_string();
    }
    let mut sortie = String::new();
    for rapport in rapports {
        for (i, ligne) in rapport.vers_yaml().lines().enumerate() {
            sortie.push_str(if i == 0 { "- " } else { "  " });
            sortie.push_str(ligne);
            sortie.push('\n');
        }
    }
    sortie
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arguments = match analyser_arguments(&args) {
        Ok(arguments) => arguments,
        Err(message) => {
            eprintln!("nos-scenario : {message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let mut resultats: Vec<Result<RapportScenario, ErreurScenario>> = Vec::new();
    let mut rapports: Vec<RapportScenario> = Vec::new();
    for chemin in &arguments.chemins {
        let fichiers = match fichiers_de(chemin) {
            Ok(fichiers) => fichiers,
            Err(erreur) => {
                afficher_erreur(chemin, &erreur);
                resultats.push(Err(erreur));
                continue;
            }
        };
        for fichier in fichiers {
            let scenario = match Scenario::charger(&fichier) {
                Ok(scenario) => scenario,
                Err(erreur) => {
                    afficher_erreur(&fichier, &erreur);
                    resultats.push(Err(erreur));
                    continue;
                }
            };
            if !garde(arguments.filtre, &scenario) {
                continue;
            }
            let problemes = scenario.verifier();
            if !problemes.is_empty() {
                afficher_problemes(&fichier, &problemes);
                resultats.push(Err(ErreurScenario::Invalide {
                    chemin: Some(fichier.clone()),
                    problemes,
                }));
                continue;
            }
            if arguments.verifier {
                println!("VALIDE {}", scenario.nom);
                resultats.push(Ok(RapportScenario {
                    nom: scenario.nom.clone(),
                    reussi: true,
                    etapes: Vec::new(),
                }));
                continue;
            }
            let mut options = OptionsExecution::depuis_environnement();
            options.dossier_captures = arguments
                .captures
                .clone()
                .unwrap_or_else(|| PathBuf::from(CAPTURES_DEFAUT))
                .join(&scenario.nom);
            options.dossier_binaires = arguments.binaires.clone();
            match scenario.executer(&options).await {
                Ok(rapport) => {
                    afficher_rapport(&rapport);
                    rapports.push(rapport.clone());
                    resultats.push(Ok(rapport));
                }
                Err(erreur) => {
                    eprintln!("ERREUR {} : {erreur}", scenario.nom);
                    resultats.push(Err(erreur));
                }
            }
        }
    }
    let mut code = code_sortie(&resultats);
    if let (Some(fichier), false) = (&arguments.rapport, arguments.verifier)
        && let Err(e) = std::fs::write(fichier, rapports_en_yaml(&rapports))
    {
        eprintln!("écriture de {} impossible : {e}", fichier.display());
        code = code.max(3);
    }
    ExitCode::from(u8::try_from(code).unwrap_or(3))
}
