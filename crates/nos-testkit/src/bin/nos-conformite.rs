//! Lance le kit de conformité des profils.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::conformite::{
    AccesEquipement, CheminProfil, CibleVerification, NatureCible, OptionsAudit, PiloteRestconf,
    SondeEquipement, SondeGnmi, SondeNetconf, TransportCible, auditer, mettre_a_jour_registre,
};
use nos_testkit::sim_gnmi::ErreurTestkit;

fn main() -> ExitCode {
    match executer(std::env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(2)),
        Err(e) => {
            eprintln!("nos-conformite : {}", e);
            ExitCode::from(2)
        }
    }
}

fn executer(args: Vec<String>) -> Result<i32, ErreurTestkit> {
    let mut profil = None;
    let mut cible = None;
    let mut serveur = "https://127.0.0.1:8080".to_string();
    let mut registre = None;
    let mut rapport = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args.get(i).map(String::as_str).unwrap_or("");
        i += 1;
        let valeur = args
            .get(i)
            .cloned()
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: format!("valeur absente pour l'option {arg}"),
            })?;
        i += 1;
        match arg {
            "--profil" => profil = Some(PathBuf::from(valeur)),
            "--cible" => cible = Some(valeur),
            "--serveur" => serveur = valeur,
            "--registre" => registre = Some(PathBuf::from(valeur)),
            "--rapport" => rapport = Some(PathBuf::from(valeur)),
            _ => {
                return Err(ErreurTestkit::Configuration {
                    raison: format!("option inconnue : {arg}"),
                });
            }
        }
    }
    let profil = profil.ok_or_else(|| ErreurTestkit::Configuration {
        raison: "option --profil requise".into(),
    })?;
    let cible = cible.ok_or_else(|| ErreurTestkit::Configuration {
        raison: "option --cible requise".into(),
    })?;
    let (nature, reference) =
        cible
            .split_once(':')
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "--cible attend nature:nom".into(),
            })?;
    let (nature, transport) = match nature {
        "simulateur" => (NatureCible::SimulateurTestkit, TransportCible::Gnmi),
        "image" => (NatureCible::ImageConstructeur, TransportCible::Gnmi),
        "materiel" => (NatureCible::MaterielReel, TransportCible::Gnmi),
        _ => {
            return Err(ErreurTestkit::Configuration {
                raison: "nature cible inconnue".into(),
            });
        }
    };
    let access = AccesEquipement::nouveau("cible", transport, reference);
    let target = match nature {
        NatureCible::SimulateurTestkit => CibleVerification::SimulateurTestkit(access.clone()),
        NatureCible::ImageConstructeur => CibleVerification::ImageConstructeur {
            image: reference.to_string(),
            acces: access.clone(),
        },
        NatureCible::MaterielReel => CibleVerification::MaterielReel {
            reference: reference.to_string(),
            acces: access.clone(),
        },
    };
    let sonde: Box<dyn SondeEquipement> = match transport {
        TransportCible::Gnmi => Box::new(SondeGnmi::externe(access, nature, None)?),
        TransportCible::Netconf => Box::new(SondeNetconf::nouvelle(access, nature, None)?),
    };
    let pilote = PiloteRestconf::nouveau(&serveur, "", "");
    let profil = CheminProfil::nouveau(&profil);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ErreurTestkit::Interne {
            raison: format!("runtime impossible : {e}"),
        })?;
    let audit = runtime.block_on(auditer(
        &profil,
        &target,
        sonde.as_ref(),
        &pilote,
        &OptionsAudit::par_defaut(),
    ))?;
    if let Some(path) = rapport {
        ecrire_rapports(&path, &audit.vers_json()?, &audit.vers_markdown())?;
    }
    if let Some(path) = registre {
        mettre_a_jour_registre(&path, &audit)?;
    }
    Ok(audit.code_sortie())
}

fn ecrire_rapports(dossier: &Path, json: &str, markdown: &str) -> Result<(), ErreurTestkit> {
    std::fs::create_dir_all(dossier).map_err(|e| ErreurTestkit::Io {
        chemin: dossier.display().to_string(),
        raison: e.to_string(),
    })?;
    std::fs::write(dossier.join("rapport.json"), json).map_err(|e| ErreurTestkit::Io {
        chemin: dossier.display().to_string(),
        raison: e.to_string(),
    })?;
    std::fs::write(dossier.join("rapport.md"), markdown).map_err(|e| ErreurTestkit::Io {
        chemin: dossier.display().to_string(),
        raison: e.to_string(),
    })?;
    Ok(())
}
