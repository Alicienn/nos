//! Équipement simulé joignable en NETCONF sur SSH.
//!
//! ```text
//! nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>]
//!         [--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>]
//!         [--module <fichier.yang>]...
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
    Authentification, ConfigSimulateur, ErreurSimulateur, ModuleYang, Simulateur, VersionBase,
    journal_vers_yaml,
};
use nos_testkit::sim_store::{NoeudXml, SchemaLeger};

const USAGE: &str = "usage : nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>] \
[--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>] \
[--module <fichier.yang>]... \
[--base 1.0|1.1|1.0,1.1] [--sans-candidate] [--running-lecture-seule] [--capacite <urn>]... \
[--comportements <fichier.yaml>] [--journal <fichier.yaml>] [--flotte <n> --port-base <p>]";

/// Arguments de la ligne de commande.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    ecoute: SocketAddr,
    nom: String,
    config_initiale: Option<PathBuf>,
    schema: Option<PathBuf>,
    modules: Vec<PathBuf>,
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
        modules: Vec::new(),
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
            "--module" => a.modules.push(valeur("--module")?.into()),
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

fn lire_module(chemin: &Path) -> Result<ModuleYang, Echec> {
    let texte = lire(chemin)?;
    let erreur = |champ: &str| {
        Echec::Usage(format!(
            "module YANG {} : déclaration {champ} absente ou invalide",
            chemin.display()
        ))
    };
    let nom = argument_yang(&texte, "module").ok_or_else(|| erreur("module"))?;
    let espace_noms = argument_yang(&texte, "namespace").ok_or_else(|| erreur("namespace"))?;
    let revision = argument_yang(&texte, "revision").ok_or_else(|| erreur("revision"))?;
    if !revision_valide(&revision) {
        return Err(erreur("revision"));
    }
    Ok(ModuleYang {
        nom,
        revision,
        espace_noms,
        texte,
    })
}

fn argument_yang(texte: &str, mot_cle: &str) -> Option<String> {
    let octets = texte.as_bytes();
    let cle = mot_cle.as_bytes();
    let mut debut = 0;
    while let Some(position) = texte.get(debut..)?.find(mot_cle) {
        let index = debut + position;
        let avant = index.checked_sub(1).and_then(|i| octets.get(i)).copied();
        let apres = octets.get(index + cle.len()).copied();
        let limite_avant = avant.is_none_or(|c| c.is_ascii_whitespace() || c == b';' || c == b'{');
        let limite_apres = apres.is_some_and(|c| c.is_ascii_whitespace());
        if limite_avant && limite_apres {
            let mut suite = texte[index + cle.len()..].trim_start();
            if let Some(reste) = suite.strip_prefix('"') {
                let fin = reste.find('"')?;
                let valeur = reste[..fin].trim();
                return (!valeur.is_empty()).then(|| valeur.to_string());
            }
            if let Some(reste) = suite.strip_prefix('\'') {
                let fin = reste.find('\'')?;
                let valeur = reste[..fin].trim();
                return (!valeur.is_empty()).then(|| valeur.to_string());
            }
            suite = suite.trim_start();
            let fin = suite.find(|c: char| c.is_whitespace() || c == ';' || c == '{')?;
            let valeur = suite[..fin].trim();
            return (!valeur.is_empty()).then(|| valeur.to_string());
        }
        debut = index + cle.len();
    }
    None
}

fn revision_valide(revision: &str) -> bool {
    let mut elements = revision.split('-');
    let Some(annee) = elements.next() else {
        return false;
    };
    let Some(mois) = elements.next() else {
        return false;
    };
    let Some(jour) = elements.next() else {
        return false;
    };
    elements.next().is_none()
        && annee.len() == 4
        && mois.len() == 2
        && jour.len() == 2
        && annee.bytes().all(|c| c.is_ascii_digit())
        && mois.bytes().all(|c| c.is_ascii_digit())
        && jour.bytes().all(|c| c.is_ascii_digit())
        && (1..=12).contains(&mois.parse::<u8>().unwrap_or(0))
        && (1..=31).contains(&jour.parse::<u8>().unwrap_or(0))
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
    for fichier in &a.modules {
        config.modules.push(lire_module(fichier)?);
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

    #[test]
    fn module_est_repetable() {
        let a = analyser_arguments(&args(&["--module", "un.yang", "--module", "deux.yang"]))
            .expect("les options module sont acceptées");
        assert_eq!(
            a.modules,
            vec![PathBuf::from("un.yang"), PathBuf::from("deux.yang")]
        );
    }

    #[test]
    fn module_charge_nom_espace_revision_et_texte() {
        let chemin =
            std::env::temp_dir().join(format!("nos-sim-module-{}.yang", std::process::id()));
        std::fs::write(
            &chemin,
            "module demo { namespace \"urn:example:demo\"; prefix d; revision 2026-11-16; }",
        )
        .expect("module temporaire écrit");
        let module = lire_module(&chemin).expect("module valide lu");
        assert_eq!(module.nom, "demo");
        assert_eq!(module.espace_noms, "urn:example:demo");
        assert_eq!(module.revision, "2026-11-16");
        assert!(module.texte.contains("namespace"));
        std::fs::remove_file(chemin).expect("module temporaire supprimé");
    }

    #[test]
    fn module_absent_est_refuse_avec_son_chemin() {
        let chemin =
            std::env::temp_dir().join(format!("nos-sim-absent-{}.yang", std::process::id()));
        let erreur = lire_module(&chemin).expect_err("fichier absent refusé");
        let Echec::Usage(message) = erreur else {
            panic!("erreur d'usage attendue")
        };
        assert!(message.contains(&chemin.display().to_string()));
    }

    #[test]
    fn module_incomplet_nomme_le_champ_et_le_fichier() {
        let chemin =
            std::env::temp_dir().join(format!("nos-sim-incomplet-{}.yang", std::process::id()));
        std::fs::write(&chemin, "module demo { namespace urn:demo; }")
            .expect("module temporaire écrit");
        let erreur = lire_module(&chemin).expect_err("révision absente refusée");
        let Echec::Usage(message) = erreur else {
            panic!("erreur d'usage attendue")
        };
        assert!(message.contains("revision"));
        assert!(message.contains(&chemin.display().to_string()));
        std::fs::remove_file(chemin).expect("module temporaire supprimé");
    }

    #[test]
    fn module_sans_nom_ou_espace_de_noms_est_refuse() {
        let chemin =
            std::env::temp_dir().join(format!("nos-sim-sans-champ-{}.yang", std::process::id()));
        for source in [
            "namespace urn:demo; revision 2026-11-16;",
            "module demo { revision 2026-11-16; }",
        ] {
            std::fs::write(&chemin, source).expect("module temporaire écrit");
            let erreur = lire_module(&chemin).expect_err("déclaration obligatoire refusée");
            let Echec::Usage(message) = erreur else {
                panic!("erreur d'usage attendue")
            };
            assert!(message.contains(&chemin.display().to_string()));
            assert!(message.contains(if source.starts_with("namespace") {
                "module"
            } else {
                "namespace"
            }));
        }
        std::fs::remove_file(chemin).expect("module temporaire supprimé");
    }
}
