//! Lance le kit de conformité des profils.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::conformite::{
    AccesEquipement, CheminProfil, CibleVerification, NatureCible, OptionsAudit, PiloteRestconf,
    PiloteServeur, ProfilVu, SondeEquipement, SondeGnmi, SondeNetconf, TransportCible, auditer,
    mettre_a_jour_registre,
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
    let mut variable_jeton = String::new();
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
            "--variable-jeton" => variable_jeton = valeur,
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
    let mut access = AccesEquipement::nouveau("cible", transport, reference);
    let pilote = PiloteRestconf::nouveau(&serveur, "", &variable_jeton);
    let profil = CheminProfil::nouveau(&profil);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ErreurTestkit::Interne {
            raison: format!("runtime impossible : {e}"),
        })?;
    if !runtime.block_on(pilote.disponible())? {
        eprintln!(
            "nos-conformite : configuration : pilote RESTCONF indisponible (intégration prévue par WP423) ; registre non modifié"
        );
        return Ok(3);
    }
    if transport == TransportCible::Gnmi {
        access.chemins_lecture = ProfilVu::lire(&profil)?
            .transports
            .first()
            .map(|t| t.chemins_lecture.clone())
            .unwrap_or_default();
    }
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
        TransportCible::Gnmi => Box::new(SondeGnmi::externe(access.clone(), nature, None)?),
        TransportCible::Netconf => Box::new(SondeNetconf::nouvelle(access.clone(), nature, None)?),
    };
    let mut options = OptionsAudit::par_defaut();
    if let Some(variable) = &access.variable_mot_de_passe
        && let Ok(secret) = std::env::var(variable)
        && secret.len() >= 6
    {
        options
            .secrets_connus
            .push(nos_testkit::sim_gnmi::SecretGnmi::nouveau(secret));
    }
    let audit = runtime.block_on(auditer(&profil, &target, sonde.as_ref(), &pilote, &options))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static ID: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn pilote_absent_ne_modifie_pas_un_registre_certifie_octet_pour_octet() {
        let dir = std::env::temp_dir().join(format!(
            "nos-conformite-cli-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dossier temporaire");
        let profile = dir.join("x");
        std::fs::create_dir_all(&profile).expect("dossier profil");
        std::fs::write(profile.join("profil.yaml"), "nom: x\nmarque: test\ntransport: { type: gnmi, encodage: json_ietf, chemins_lecture: [/interfaces] }\n").expect("profil fixture");
        let registry = dir.join("registre.yaml");
        let contenu = "version_format: 1\nprofils:\n  x:\n    niveau: certifie\n    signature_humaine: { signataire: humain, empreinte_profil: aa }\n";
        std::fs::write(&registry, contenu).expect("registre fixture");
        let code = executer(vec![
            "--profil".into(),
            profile.display().to_string(),
            "--cible".into(),
            "image:x".into(),
            "--registre".into(),
            registry.display().to_string(),
        ])
        .expect("erreur de configuration codée");
        assert_eq!(code, 3);
        assert_eq!(
            std::fs::read(&registry).expect("registre relu"),
            contenu.as_bytes()
        );
        std::fs::remove_dir_all(dir).expect("nettoyage fixture");
    }
}
