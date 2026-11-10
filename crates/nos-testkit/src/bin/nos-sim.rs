//! Équipement simulé joignable en NETCONF sur SSH.
//!
//! ```text
//! nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>]
//!         [--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>]
//!         [--base 1.0|1.1|1.0,1.1] [--sans-candidate] [--running-lecture-seule]
//!         [--capacite <urn>]... [--comportements <fichier.yaml>] [--journal <fichier.yaml>]
//!         [--flotte <n> --port-base <p>]
//! ```
//!
//! Identifiants : variables d'environnement `NOS_SIM_UTILISATEUR` (défaut `admin`) et
//! `NOS_SIM_MOT_DE_PASSE`, ou `--cle-autorisee`. Sans l'un ni l'autre : code de sortie 2.
//!
//! Codes de sortie : 0 arrêt normal, 2 arguments, identifiants ou configuration invalides,
//! 3 erreur d'exécution.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use nos_testkit::sim_comportements::Comportements;
use nos_testkit::sim_flotte::{ConfigFlotte, Flotte};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, ErreurSimulateur, Simulateur, VersionBase,
    journal_vers_yaml,
};
use nos_testkit::sim_store::{NoeudXml, SchemaLeger};

const USAGE: &str = "usage : nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>] \
[--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>] \
[--base 1.0|1.1|1.0,1.1] [--sans-candidate] [--running-lecture-seule] [--capacite <urn>]... \
[--comportements <fichier.yaml>] [--journal <fichier.yaml>] [--flotte <n> --port-base <p>]";

/// Arguments de la ligne de commande.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    ecoute: SocketAddr,
    nom: String,
    config_initiale: Option<PathBuf>,
    schema: Option<PathBuf>,
    cle_hote: Option<PathBuf>,
    cle_autorisee: Option<PathBuf>,
    base: Vec<VersionBase>,
    sans_candidate: bool,
    running_lecture_seule: bool,
    capacites: Vec<String>,
    comportements: Option<PathBuf>,
    journal: Option<PathBuf>,
    flotte: Option<usize>,
    port_base: u16,
}

/// Échec de `nos-sim`, avec son code de sortie.
#[derive(Debug)]
enum Echec {
    /// Arguments, identifiants ou configuration invalides (code 2).
    Usage(String),
    /// Erreur d'exécution (code 3).
    Execution(String),
}

fn analyser_arguments(args: &[String]) -> Result<Arguments, String> {
    let mut a = Arguments {
        ecoute: SocketAddr::from(([0, 0, 0, 0], 830)),
        nom: "sim".to_string(),
        config_initiale: None,
        schema: None,
        cle_hote: None,
        cle_autorisee: None,
        base: vec![VersionBase::V1_0, VersionBase::V1_1],
        sans_candidate: false,
        running_lecture_seule: false,
        capacites: Vec::new(),
        comportements: None,
        journal: None,
        flotte: None,
        port_base: 0,
    };
    let mut iter = args.iter();
    while let Some(option) = iter.next() {
        let mut valeur = |nom: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{nom} attend une valeur"))
        };
        match option.as_str() {
            "--ecoute" => {
                let texte = valeur("--ecoute")?;
                a.ecoute = texte
                    .parse()
                    .map_err(|_| format!("adresse d'écoute invalide : {texte}"))?;
            }
            "--nom" => a.nom = valeur("--nom")?,
            "--config-initiale" => a.config_initiale = Some(valeur("--config-initiale")?.into()),
            "--schema" => a.schema = Some(valeur("--schema")?.into()),
            "--cle-hote" => a.cle_hote = Some(valeur("--cle-hote")?.into()),
            "--cle-autorisee" => a.cle_autorisee = Some(valeur("--cle-autorisee")?.into()),
            "--base" => a.base = versions_base(&valeur("--base")?)?,
            "--sans-candidate" => a.sans_candidate = true,
            "--running-lecture-seule" => a.running_lecture_seule = true,
            "--capacite" => a.capacites.push(valeur("--capacite")?),
            "--comportements" => a.comportements = Some(valeur("--comportements")?.into()),
            "--journal" => a.journal = Some(valeur("--journal")?.into()),
            "--flotte" => {
                let texte = valeur("--flotte")?;
                a.flotte = Some(
                    texte
                        .parse()
                        .map_err(|_| format!("nombre d'équipements invalide : {texte}"))?,
                );
            }
            "--port-base" => {
                let texte = valeur("--port-base")?;
                a.port_base = texte
                    .parse()
                    .map_err(|_| format!("port de base invalide : {texte}"))?;
            }
            autre => return Err(format!("option inconnue : {autre}")),
        }
    }
    Ok(a)
}

fn versions_base(texte: &str) -> Result<Vec<VersionBase>, String> {
    let mut versions = Vec::new();
    for morceau in texte.split(',') {
        let version = match morceau.trim() {
            "1.0" => VersionBase::V1_0,
            "1.1" => VersionBase::V1_1,
            autre => return Err(format!("version de base inconnue : {autre}")),
        };
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

fn lire(chemin: &Path) -> Result<String, Echec> {
    std::fs::read_to_string(chemin)
        .map_err(|e| Echec::Usage(format!("lecture de {} impossible : {e}", chemin.display())))
}

/// Identifiants : clés autorisées, sinon variables d'environnement.
fn identifiants(a: &Arguments) -> Result<Authentification, Echec> {
    let utilisateur = std::env::var("NOS_SIM_UTILISATEUR")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "admin".to_string());
    if let Some(fichier) = &a.cle_autorisee {
        let cles: Vec<String> = lire(fichier)?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        if cles.is_empty() {
            return Err(Echec::Usage(format!(
                "aucune clé publique dans {}",
                fichier.display()
            )));
        }
        return Ok(Authentification::ClesPubliques {
            utilisateur,
            cles_openssh: cles,
        });
    }
    match std::env::var("NOS_SIM_MOT_DE_PASSE") {
        Ok(mot_de_passe) if !mot_de_passe.is_empty() => Ok(Authentification::MotDePasse {
            utilisateur,
            mot_de_passe,
        }),
        _ => Err(Echec::Usage(
            "aucun identifiant : définir la variable d'environnement NOS_SIM_MOT_DE_PASSE \
(et NOS_SIM_UTILISATEUR, « admin » par défaut) ou passer --cle-autorisee <fichier.pub>"
                .to_string(),
        )),
    }
}

fn construire_config(
    a: &Arguments,
    authentification: Authentification,
) -> Result<ConfigSimulateur, Echec> {
    let mut config = ConfigSimulateur::nouvelle(&a.nom, authentification);
    config.ecoute = a.ecoute;
    config.versions_base = a.base.clone();
    config.avec_candidate = !a.sans_candidate;
    config.running_modifiable = !a.running_lecture_seule;
    config.capacites_supplementaires = a.capacites.clone();
    if let Some(fichier) = &a.cle_hote {
        config.cle_hote = nos_testkit::sim_netconf::CleHote::Fichier(fichier.clone());
    }
    if let Some(fichier) = &a.config_initiale {
        let donnees = NoeudXml::analyser(&lire(fichier)?)
            .map_err(|e| Echec::Usage(format!("{} : {e}", fichier.display())))?;
        config.config_initiale = Some(Arc::new(donnees));
    }
    if let Some(fichier) = &a.schema {
        config.schema = SchemaLeger::depuis_yaml(&lire(fichier)?)
            .map_err(|e| Echec::Usage(format!("{} : {e}", fichier.display())))?;
    }
    if let Some(fichier) = &a.comportements {
        config.comportements = Comportements::depuis_yaml(&lire(fichier)?)
            .map_err(|e| Echec::Usage(format!("{} : {e}", fichier.display())))?;
    }
    Ok(config)
}

fn echec_demarrage(e: &ErreurSimulateur) -> Echec {
    match e {
        ErreurSimulateur::Configuration { .. } | ErreurSimulateur::CleHote { .. } => {
            Echec::Usage(e.to_string())
        }
        _ => Echec::Execution(e.to_string()),
    }
}

/// Attend `SIGINT` ou `SIGTERM`.
async fn attendre_arret() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminaison) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminaison.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn ecrire_journal(chemin: &Path, yaml: &str) -> Result<(), Echec> {
    std::fs::write(chemin, yaml)
        .map_err(|e| Echec::Execution(format!("écriture de {} impossible : {e}", chemin.display())))
}

async fn executer(args: Vec<String>) -> Result<(), Echec> {
    let a = analyser_arguments(&args).map_err(Echec::Usage)?;
    let authentification = identifiants(&a)?;
    let config = construire_config(&a, authentification)?;
    if let Some(nombre) = a.flotte {
        let flotte = Flotte::demarrer(ConfigFlotte {
            prefixe_nom: format!("{}-", a.nom),
            nombre,
            gabarit: config,
            ip: a.ecoute.ip(),
            port_base: a.port_base,
            surcharges: BTreeMap::new(),
        })
        .await
        .map_err(|e| echec_demarrage(&e))?;
        let mut journal = Vec::new();
        for (nom, adresse) in flotte.equipements() {
            if let Some(sim) = flotte.simulateur(&nom) {
                println!("nos-sim pret {nom} {adresse} {}", sim.empreinte_cle_hote());
            }
        }
        attendre_arret().await;
        if a.journal.is_some() {
            for (nom, _) in flotte.equipements() {
                if let Some(sim) = flotte.simulateur(&nom) {
                    journal.extend(sim.journal());
                }
            }
        }
        flotte.arreter().await;
        if let Some(chemin) = &a.journal {
            ecrire_journal(chemin, &journal_vers_yaml(&journal))?;
        }
        return Ok(());
    }
    let sim = Simulateur::demarrer(config)
        .await
        .map_err(|e| echec_demarrage(&e))?;
    println!(
        "nos-sim pret {} {} {}",
        sim.nom(),
        sim.adresse(),
        sim.empreinte_cle_hote()
    );
    attendre_arret().await;
    let journal = sim.journal();
    sim.arreter().await;
    if let Some(chemin) = &a.journal {
        ecrire_journal(chemin, &journal_vers_yaml(&journal))?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--aide" || a == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    match executer(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Echec::Usage(message)) => {
            eprintln!("nos-sim : {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Echec::Execution(message)) => {
            eprintln!("nos-sim : {message}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defauts() {
        let a = analyser_arguments(&[]).unwrap();
        assert_eq!(a.ecoute, "0.0.0.0:830".parse::<SocketAddr>().unwrap());
        assert_eq!(a.base.len(), 2);
        assert!(!a.sans_candidate);
    }

    #[test]
    fn options_completes() {
        let a = analyser_arguments(&args(&[
            "--ecoute",
            "127.0.0.1:0",
            "--nom",
            "x",
            "--base",
            "1.0",
            "--sans-candidate",
            "--capacite",
            "urn:a",
            "--capacite",
            "urn:b",
            "--flotte",
            "3",
            "--port-base",
            "2000",
        ]))
        .unwrap();
        assert_eq!(a.nom, "x");
        assert_eq!(a.base, vec![VersionBase::V1_0]);
        assert!(a.sans_candidate);
        assert_eq!(a.capacites, vec!["urn:a".to_string(), "urn:b".to_string()]);
        assert_eq!(a.flotte, Some(3));
        assert_eq!(a.port_base, 2000);
    }

    #[test]
    fn options_invalides() {
        for mauvais in [
            &["--ecoute", "pas-une-adresse"][..],
            &["--ecoute"],
            &["--base", "2.0"],
            &["--flotte", "x"],
            &["--inconnue"],
        ] {
            assert!(analyser_arguments(&args(mauvais)).is_err(), "{mauvais:?}");
        }
    }
}
