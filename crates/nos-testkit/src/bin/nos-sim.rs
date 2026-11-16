//! Équipement simulé joignable en NETCONF sur SSH.
//!
//! ```text
//! nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>]
//!         [--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>]
//!         [--module <fichier.yang>]...
//!         [--base 1.0|1.1|1.0,1.1] [--without-candidate] [--running-reading-sole]
//!         [--capacite <urn>]... [--comportements <fichier.yaml>] [--journal <fichier.yaml>]
//!         [--flotte <n> --port-base <p>]
//! ```
//!
//! Credentials : variables d'environment `NOS_SIM_UTILISATEUR` (défaut `admin`) and
//! `NOS_SIM_MOT_DE_PASSE`, or `--key-authorized_value`. Without l'one nor l'other : code de output 2.
//!
//! Codes de output : 0 arrêt normal, 2 arguments, identifiers or configuration invalid_items,
//! 3 error d'exécution.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use nos_testkit::sim_behaviors::Behaviors;
use nos_testkit::sim_fleet::{ConfigFleet, Fleet};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, SimulatorError, ModuleYang, Simulator, VersionBase,
    log_to_yaml,
};
use nos_testkit::sim_store::{NodeXml, LightSchema};

const USAGE: &str = "usage : nos-sim --ecoute <ip:port> [--nom <nom>] [--config-initiale <fichier.xml>] \
[--schema <fichier.yaml>] [--cle-hote <fichier>] [--cle-autorisee <fichier.pub>] \
[--module <fichier.yang>]... \
[--base 1.0|1.1|1.0,1.1] [--sans-candidate] [--running-lecture-seule] [--capacite <urn>]... \
[--comportements <fichier.yaml>] [--journal <fichier.yaml>] [--flotte <n> --port-base <p>]";

/// Arguments de la ligne de commande.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    listen: SocketAddr,
    name: String,
    config_initial: Option<PathBuf>,
    schema: Option<PathBuf>,
    modules: Vec<PathBuf>,
    host_key: Option<PathBuf>,
    authorized_key: Option<PathBuf>,
    base: Vec<VersionBase>,
    without_candidate: bool,
    running_read_only: bool,
    capabilities: Vec<String>,
    behaviors: Option<PathBuf>,
    log: Option<PathBuf>,
    fleet: Option<usize>,
    port_base: u16,
}

/// Échec de `nos-sim`, avec son code de sortie.
#[derive(Debug)]
enum Failure {
    /// Arguments, identifiants ou configuration invalides (code 2).
    Usage(String),
    /// Erreur d'exécution (code 3).
    Execution(String),
}

fn parse_arguments(args: &[String]) -> Result<Arguments, String> {
    let mut a = Arguments {
        listen: SocketAddr::from(([0, 0, 0, 0], 830)),
        name: "sim".to_string(),
        config_initial: None,
        schema: None,
        modules: Vec::new(),
        host_key: None,
        authorized_key: None,
        base: vec![VersionBase::V1_0, VersionBase::V1_1],
        without_candidate: false,
        running_read_only: false,
        capabilities: Vec::new(),
        behaviors: None,
        log: None,
        fleet: None,
        port_base: 0,
    };
    let mut iter = args.iter();
    while let Some(option) = iter.next() {
        let mut value = |name: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} attend une valeur"))
        };
        match option.as_str() {
            "--ecoute" => {
                let text = value("--ecoute")?;
                a.listen = text
                    .parse()
                    .map_err(|_| format!("adresse d'écoute invalide : {text}"))?;
            }
            "--nom" => a.name = value("--nom")?,
            "--config-initiale" => a.config_initial = Some(value("--config-initiale")?.into()),
            "--schema" => a.schema = Some(value("--schema")?.into()),
            "--module" => a.modules.push(value("--module")?.into()),
            "--cle-hote" => a.host_key = Some(value("--cle-hote")?.into()),
            "--cle-autorisee" => a.authorized_key = Some(value("--cle-autorisee")?.into()),
            "--base" => a.base = versions_base(&value("--base")?)?,
            "--sans-candidate" => a.without_candidate = true,
            "--running-lecture-seule" => a.running_read_only = true,
            "--capacite" => a.capabilities.push(value("--capacite")?),
            "--comportements" => a.behaviors = Some(value("--comportements")?.into()),
            "--journal" => a.log = Some(value("--journal")?.into()),
            "--flotte" => {
                let text = value("--flotte")?;
                a.fleet = Some(
                    text
                        .parse()
                        .map_err(|_| format!("nombre d'équipements invalide : {text}"))?,
                );
            }
            "--port-base" => {
                let text = value("--port-base")?;
                a.port_base = text
                    .parse()
                    .map_err(|_| format!("port de base invalide : {text}"))?;
            }
            other => return Err(format!("option inconnue : {other}")),
        }
    }
    Ok(a)
}

fn versions_base(text: &str) -> Result<Vec<VersionBase>, String> {
    let mut versions = Vec::new();
    for chunk in text.split(',') {
        let version = match chunk.trim() {
            "1.0" => VersionBase::V1_0,
            "1.1" => VersionBase::V1_1,
            other => return Err(format!("version de base inconnue : {other}")),
        };
        if !versions.contains(&version) {
            versions.push(version);
        }
    }
    Ok(versions)
}

fn read(path: &Path) -> Result<String, Failure> {
    std::fs::read_to_string(path)
        .map_err(|e| Failure::Usage(format!("lecture de {} impossible : {e}", path.display())))
}

fn lire_module(path: &Path) -> Result<ModuleYang, Failure> {
    let text = read(path)?;
    let error = |field: &str| {
        Failure::Usage(format!(
            "module YANG {} : déclaration {field} absente ou invalide",
            path.display()
        ))
    };
    let name = argument_yang(&text, "module").ok_or_else(|| error("module"))?;
    let namespace_names = argument_yang(&text, "namespace").ok_or_else(|| error("namespace"))?;
    let revision = argument_yang(&text, "revision").ok_or_else(|| error("revision"))?;
    if !revision_valid(&revision) {
        return Err(error("revision"));
    }
    Ok(ModuleYang {
        name,
        revision,
        namespace_names,
        text,
    })
}

fn argument_yang(text: &str, keyword: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let key = keyword.as_bytes();
    let mut start = 0;
    while let Some(position) = text.get(start..)?.find(keyword) {
        let index = start + position;
        let prior = index.checked_sub(1).and_then(|i| bytes.get(i)).copied();
        let after = bytes.get(index + key.len()).copied();
        let limite_avant = prior.is_none_or(|c| c.is_ascii_whitespace() || c == b';' || c == b'{');
        let limite_apres = after.is_some_and(|c| c.is_ascii_whitespace());
        if limite_avant && limite_apres {
            let mut sequence = text[index + key.len()..].trim_start();
            if let Some(remains) = sequence.strip_prefix('"') {
                let end = remains.find('"')?;
                let value = remains[..end].trim();
                return (!value.is_empty()).then(|| value.to_string());
            }
            if let Some(remains) = sequence.strip_prefix('\'') {
                let end = remains.find('\'')?;
                let value = remains[..end].trim();
                return (!value.is_empty()).then(|| value.to_string());
            }
            sequence = sequence.trim_start();
            let end = sequence.find(|c: char| c.is_whitespace() || c == ';' || c == '{')?;
            let value = sequence[..end].trim();
            return (!value.is_empty()).then(|| value.to_string());
        }
        start = index + key.len();
    }
    None
}

fn revision_valid(revision: &str) -> bool {
    let mut elements = revision.split('-');
    let Some(annee) = elements.next() else {
        return false;
    };
    let Some(mois) = elements.next() else {
        return false;
    };
    let Some(day) = elements.next() else {
        return false;
    };
    elements.next().is_none()
        && annee.len() == 4
        && mois.len() == 2
        && day.len() == 2
        && annee.bytes().all(|c| c.is_ascii_digit())
        && mois.bytes().all(|c| c.is_ascii_digit())
        && day.bytes().all(|c| c.is_ascii_digit())
        && (1..=12).contains(&mois.parse::<u8>().unwrap_or(0))
        && (1..=31).contains(&day.parse::<u8>().unwrap_or(0))
}

/// Identifiants : clés autorisées, sinon variables d'environnement.
fn identifiers(a: &Arguments) -> Result<Authentication, Failure> {
    let user = std::env::var("NOS_SIM_UTILISATEUR")
        .ok()
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "admin".to_string());
    if let Some(file) = &a.authorized_key {
        let keys: Vec<String> = read(file)?
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(str::to_string)
            .collect();
        if keys.is_empty() {
            return Err(Failure::Usage(format!(
                "aucune clé publique dans {}",
                file.display()
            )));
        }
        return Ok(Authentication::PublicKeys {
            user,
            openssh_keys: keys,
        });
    }
    match std::env::var("NOS_SIM_MOT_DE_PASSE") {
        Ok(password) if !password.is_empty() => Ok(Authentication::Password {
            user,
            password,
        }),
        _ => Err(Failure::Usage(
            "aucun identifiant : définir la variable d'environnement NOS_SIM_MOT_DE_PASSE \
(et NOS_SIM_UTILISATEUR, « admin » par défaut) ou passer --cle-autorisee <fichier.pub>"
                .to_string(),
        )),
    }
}

fn build_config(
    a: &Arguments,
    authentication: Authentication,
) -> Result<ConfigSimulator, Failure> {
    let mut config = ConfigSimulator::new_value(&a.name, authentication);
    config.listen = a.listen;
    config.versions_base = a.base.clone();
    config.with_candidate = !a.without_candidate;
    config.running_modifiable = !a.running_read_only;
    config.capabilities_additional = a.capabilities.clone();
    if let Some(file) = &a.host_key {
        config.host_key = nos_testkit::sim_netconf::HostKey::File(file.clone());
    }
    if let Some(file) = &a.config_initial {
        let data = NodeXml::parse(&read(file)?)
            .map_err(|e| Failure::Usage(format!("{} : {e}", file.display())))?;
        config.config_initial = Some(Arc::new(data));
    }
    if let Some(file) = &a.schema {
        config.schema = LightSchema::from_yaml(&read(file)?)
            .map_err(|e| Failure::Usage(format!("{} : {e}", file.display())))?;
    }
    for file in &a.modules {
        config.modules.push(lire_module(file)?);
    }
    if let Some(file) = &a.behaviors {
        config.behaviors = Behaviors::from_yaml(&read(file)?)
            .map_err(|e| Failure::Usage(format!("{} : {e}", file.display())))?;
    }
    Ok(config)
}

fn startup_failure(e: &SimulatorError) -> Failure {
    match e {
        SimulatorError::Configuration { .. } | SimulatorError::HostKey { .. } => {
            Failure::Usage(e.to_string())
        }
        _ => Failure::Execution(e.to_string()),
    }
}

/// Attend `SIGINT` ou `SIGTERM`.
async fn wait_stop() {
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

fn write_log(path: &Path, yaml: &str) -> Result<(), Failure> {
    std::fs::write(path, yaml)
        .map_err(|e| Failure::Execution(format!("écriture de {} impossible : {e}", path.display())))
}

async fn execute(args: Vec<String>) -> Result<(), Failure> {
    let a = parse_arguments(&args).map_err(Failure::Usage)?;
    let authentication = identifiers(&a)?;
    let config = build_config(&a, authentication)?;
    if let Some(count) = a.fleet {
        let fleet = Fleet::start(ConfigFleet {
            prefix_name: format!("{}-", a.name),
            count,
            template: config,
            ip: a.listen.ip(),
            port_base: a.port_base,
            overloads: BTreeMap::new(),
        })
        .await
        .map_err(|e| startup_failure(&e))?;
        let mut log = Vec::new();
        for (name, address) in fleet.devices() {
            if let Some(sim) = fleet.simulator(&name) {
                println!("nos-sim pret {name} {address} {}", sim.fingerprint_host_key());
            }
        }
        wait_stop().await;
        if a.log.is_some() {
            for (name, _) in fleet.devices() {
                if let Some(sim) = fleet.simulator(&name) {
                    log.extend(sim.log());
                }
            }
        }
        fleet.stop().await;
        if let Some(path) = &a.log {
            write_log(path, &log_to_yaml(&log))?;
        }
        return Ok(());
    }
    let sim = Simulator::start(config)
        .await
        .map_err(|e| startup_failure(&e))?;
    println!(
        "nos-sim pret {} {} {}",
        sim.name(),
        sim.address(),
        sim.fingerprint_host_key()
    );
    wait_stop().await;
    let log = sim.log();
    sim.stop().await;
    if let Some(path) = &a.log {
        write_log(path, &log_to_yaml(&log))?;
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
    match execute(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            eprintln!("nos-sim : {message}");
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Execution(message)) => {
            eprintln!("nos-sim : {message}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defaults() {
        let a = parse_arguments(&[]).unwrap();
        assert_eq!(a.listen, "0.0.0.0:830".parse::<SocketAddr>().unwrap());
        assert_eq!(a.base.len(), 2);
        assert!(!a.without_candidate);
    }

    #[test]
    fn options_complete() {
        let a = parse_arguments(&args(&[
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
        assert_eq!(a.name, "x");
        assert_eq!(a.base, vec![VersionBase::V1_0]);
        assert!(a.without_candidate);
        assert_eq!(a.capabilities, vec!["urn:a".to_string(), "urn:b".to_string()]);
        assert_eq!(a.fleet, Some(3));
        assert_eq!(a.port_base, 2000);
    }

    #[test]
    fn invalid_options() {
        for bad in [
            &["--ecoute", "pas-une-adresse"][..],
            &["--ecoute"],
            &["--base", "2.0"],
            &["--flotte", "x"],
            &["--inconnue"],
        ] {
            assert!(parse_arguments(&args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn module_est_repetable() {
        let a = parse_arguments(&args(&["--module", "un.yang", "--module", "deux.yang"]))
            .expect("les options module sont acceptées");
        assert_eq!(
            a.modules,
            vec![PathBuf::from("un.yang"), PathBuf::from("deux.yang")]
        );
    }

    #[test]
    fn module_charge_nom_espace_revision_et_texte() {
        let path =
            std::env::temp_dir().join(format!("nos-sim-module-{}.yang", std::process::id()));
        std::fs::write(
            &path,
            "module demo { namespace \"urn:example:demo\"; prefix d; revision 2026-11-16; }",
        )
        .expect("module temporaire écrit");
        let module = lire_module(&path).expect("module valide lu");
        assert_eq!(module.name, "demo");
        assert_eq!(module.namespace_names, "urn:example:demo");
        assert_eq!(module.revision, "2026-11-16");
        assert!(module.text.contains("namespace"));
        std::fs::remove_file(path).expect("module temporaire supprimé");
    }

    #[test]
    fn module_absent_est_refuse_avec_son_chemin() {
        let path =
            std::env::temp_dir().join(format!("nos-sim-absent-{}.yang", std::process::id()));
        let error = lire_module(&path).expect_err("fichier absent refusé");
        let Failure::Usage(message) = error else {
            panic!("erreur d'usage attendue")
        };
        assert!(message.contains(&path.display().to_string()));
    }

    #[test]
    fn module_incomplet_nomme_le_champ_et_le_fichier() {
        let path =
            std::env::temp_dir().join(format!("nos-sim-incomplet-{}.yang", std::process::id()));
        std::fs::write(&path, "module demo { namespace urn:demo; }")
            .expect("module temporaire écrit");
        let error = lire_module(&path).expect_err("révision absente refusée");
        let Failure::Usage(message) = error else {
            panic!("erreur d'usage attendue")
        };
        assert!(message.contains("revision"));
        assert!(message.contains(&path.display().to_string()));
        std::fs::remove_file(path).expect("module temporaire supprimé");
    }

    #[test]
    fn module_sans_nom_ou_espace_de_noms_est_refuse() {
        let path =
            std::env::temp_dir().join(format!("nos-sim-sans-champ-{}.yang", std::process::id()));
        for source in [
            "namespace urn:demo; revision 2026-11-16;",
            "module demo { revision 2026-11-16; }",
        ] {
            std::fs::write(&path, source).expect("module temporaire écrit");
            let error = lire_module(&path).expect_err("déclaration obligatoire refusée");
            let Failure::Usage(message) = error else {
                panic!("erreur d'usage attendue")
            };
            assert!(message.contains(&path.display().to_string()));
            assert!(message.contains(if source.starts_with("namespace") {
                "module"
            } else {
                "namespace"
            }));
        }
        std::fs::remove_file(path).expect("module temporaire supprimé");
    }
}
