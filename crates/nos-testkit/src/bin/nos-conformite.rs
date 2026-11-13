//! Lance le kit de conformité des profils.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::conformite::{
    AccesEquipement, CheminProfil, CibleVerification, NatureCible, OptionsAudit, PiloteRestconf,
    PiloteServeur, ProfilVu, SondeEquipement, SondeGnmi, SondeNetconf, TransportCible,
    VerificationTlsControle, auditer, mettre_a_jour_registre,
};
use nos_testkit::sim_gnmi::ErreurTestkit;

fn main() -> ExitCode {
    match executer(std::env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(2)),
        Err(e) => {
            let args: Vec<String> = std::env::args().skip(1).collect();
            let secrets = secrets_environnement(&args);
            eprintln!(
                "nos-conformite : {}",
                masquer_courts(&e.to_string(), &secrets)
            );
            ExitCode::from(2)
        }
    }
}

fn secrets_environnement(args: &[String]) -> Vec<String> {
    ["--variable-mot-de-passe", "--variable-jeton"]
        .into_iter()
        .filter_map(|option| {
            args.windows(2)
                .find(|p| p[0] == option)
                .and_then(|p| std::env::var(&p[1]).ok())
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn masquer_courts(texte: &str, secrets: &[String]) -> String {
    let mut resultat = texte.to_string();
    for secret in secrets.iter().filter(|s| s.len() < 6) {
        let mut sortie = String::with_capacity(resultat.len());
        let mut debut = 0;
        while let Some(offset) = resultat[debut..].find(secret) {
            let index = debut + offset;
            let fin = index + secret.len();
            let bord_gauche = index == 0
                || !resultat[..index]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            let bord_droit = fin == resultat.len()
                || !resultat[fin..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            if bord_gauche && bord_droit {
                sortie.push_str(&resultat[debut..index]);
                sortie.push_str("***");
                debut = fin;
            } else {
                sortie.push_str(&resultat[debut..fin]);
                debut = fin;
            }
        }
        sortie.push_str(&resultat[debut..]);
        resultat = sortie;
    }
    resultat
}

fn masquer_json_courts(json: &str, secret: &str) -> String {
    fn parcourir(valeur: &mut serde_json::Value, secret: &str) {
        match valeur {
            serde_json::Value::Object(objet) => {
                for valeur in objet.values_mut() {
                    parcourir(valeur, secret);
                }
            }
            serde_json::Value::Array(valeurs) => {
                for valeur in valeurs {
                    parcourir(valeur, secret);
                }
            }
            serde_json::Value::String(texte) => {
                *texte = masquer_courts(texte, &[secret.to_string()]);
            }
            _ => {}
        }
    }
    let Ok(mut valeur) = serde_json::from_str::<serde_json::Value>(json) else {
        return masquer_courts(json, &[secret.to_string()]);
    };
    parcourir(&mut valeur, secret);
    serde_json::to_string(&valeur).unwrap_or_else(|_| masquer_courts(json, &[secret.to_string()]))
}

fn executer(args: Vec<String>) -> Result<i32, ErreurTestkit> {
    let mut profil = None;
    let mut cible = None;
    let mut serveur = "https://127.0.0.1:8080".to_string();
    let mut variable_jeton = String::new();
    let mut registre = None;
    let mut rapport = None;
    let mut transport = TransportCible::Gnmi;
    let mut adresse = None;
    let mut utilisateur = None;
    let mut variable_mot_de_passe = None;
    let mut empreinte_tls = None;
    let mut nom_tls = None;
    let mut empreinte_cle_hote = None;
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
            "--transport" => {
                transport = match valeur.as_str() {
                    "gnmi" => TransportCible::Gnmi,
                    "netconf" => TransportCible::Netconf,
                    _ => {
                        return Err(ErreurTestkit::Configuration {
                            raison: "--transport attend gnmi ou netconf".into(),
                        });
                    }
                }
            }
            "--adresse" => adresse = Some(valeur),
            "--utilisateur" => utilisateur = Some(valeur),
            "--variable-mot-de-passe" => variable_mot_de_passe = Some(valeur),
            "--empreinte-tls" => empreinte_tls = Some(valeur),
            "--nom-tls" => nom_tls = Some(valeur),
            "--empreinte-cle-hote" => empreinte_cle_hote = Some(valeur),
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
    let (nature_texte, reference) =
        cible
            .split_once(':')
            .ok_or_else(|| ErreurTestkit::Configuration {
                raison: "--cible attend nature:nom".into(),
            })?;
    let nature = match nature_texte {
        "simulateur" => NatureCible::SimulateurTestkit,
        "image" => NatureCible::ImageConstructeur,
        "materiel" => NatureCible::MaterielReel,
        _ => {
            return Err(ErreurTestkit::Configuration {
                raison: "nature cible inconnue".into(),
            });
        }
    };
    let adresse = adresse.ok_or_else(|| ErreurTestkit::Configuration {
        raison: "option --adresse requise pour joindre la cible".into(),
    })?;
    let mut access = AccesEquipement::nouveau("cible", transport, &adresse);
    access.utilisateur = utilisateur;
    access.variable_mot_de_passe = variable_mot_de_passe;
    access.nom_tls = nom_tls;
    access.empreinte_cle_hote = empreinte_cle_hote;
    if transport == TransportCible::Gnmi {
        access.verification_tls = Some(VerificationTlsControle::Empreinte(
            empreinte_tls.ok_or_else(|| ErreurTestkit::Configuration {
                raison: "option --empreinte-tls requise pour gNMI".into(),
            })?,
        ));
    } else if access.empreinte_cle_hote.is_none() {
        return Err(ErreurTestkit::Configuration {
            raison: "option --empreinte-cle-hote requise pour NETCONF".into(),
        });
    }
    let pilote = PiloteRestconf::nouveau(&serveur, "", &variable_jeton);
    let profil = CheminProfil::nouveau(&profil);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ErreurTestkit::Interne {
            raison: format!("runtime impossible : {e}"),
        })?;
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
        TransportCible::Netconf => Box::new(SondeNetconf::nouvelle_pour_profil(
            access.clone(),
            nature,
            None,
            &profil,
        )?),
    };
    let capacites = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), sonde.capacites()).await
    });
    if !matches!(capacites, Ok(Ok(_))) {
        eprintln!(
            "nos-conformite : configuration : sonde de la cible indisponible ; registre non modifié"
        );
        return Ok(4);
    }
    if !runtime.block_on(pilote.disponible())? {
        eprintln!(
            "nos-conformite : configuration : pilote RESTCONF indisponible (intégration prévue par WP423) ; registre non modifié"
        );
        return Ok(3);
    }
    let mut options = OptionsAudit::par_defaut();
    let mut secrets_courts = Vec::new();
    if let Some(variable) = &access.variable_mot_de_passe
        && let Ok(secret) = std::env::var(variable)
        && !secret.is_empty()
    {
        if secret.len() >= 6 {
            options
                .secrets_connus
                .push(nos_testkit::sim_gnmi::SecretGnmi::nouveau(secret));
        } else {
            secrets_courts.push(secret);
        }
    }
    if !variable_jeton.is_empty()
        && let Ok(secret) = std::env::var(&variable_jeton)
        && !secret.is_empty()
    {
        if secret.len() >= 6 {
            options
                .secrets_connus
                .push(nos_testkit::sim_gnmi::SecretGnmi::nouveau(secret));
        } else {
            secrets_courts.push(secret);
        }
    }
    let audit = runtime.block_on(auditer(&profil, &target, sonde.as_ref(), &pilote, &options))?;
    let capacites_apres_audit = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), sonde.capacites()).await
    });
    si_sonde_disponible_apres_audit(capacites_apres_audit, || {
        if let Some(path) = rapport {
            let mut json = audit.vers_json()?;
            let mut markdown = audit.vers_markdown();
            for secret in &secrets_courts {
                json = masquer_json_courts(&json, secret);
                markdown = masquer_courts(&markdown, std::slice::from_ref(secret));
            }
            ecrire_rapports(&path, &json, &markdown)?;
        }
        if let Some(path) = registre {
            mettre_a_jour_registre(&path, &audit)?;
        }
        Ok(audit.code_sortie())
    })
}

fn si_sonde_disponible_apres_audit<T, E, F>(
    capacites: Result<Result<T, E>, tokio::time::error::Elapsed>,
    suite: F,
) -> Result<i32, ErreurTestkit>
where
    F: FnOnce() -> Result<i32, ErreurTestkit>,
{
    if matches!(capacites, Ok(Ok(_))) {
        suite()
    } else {
        eprintln!(
            "nos-conformite : sonde de la cible indisponible après audit ; registre non modifié"
        );
        Ok(4)
    }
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
    fn sonde_injoignable_ne_modifie_pas_un_registre_certifie_signe_octet_pour_octet() {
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
        let contenu = format!(
            "version_format: 1\nprofils:\n  x:\n    niveau: certifie\n    empreinte_profil: {}\n    signature_humaine: {{ signataire: humain, empreinte_profil: {} }}\n",
            "a".repeat(64),
            "a".repeat(64)
        );
        std::fs::write(&registry, &contenu).expect("registre fixture");
        let code = executer(vec![
            "--profil".into(),
            profile.display().to_string(),
            "--cible".into(),
            "image:x".into(),
            "--adresse".into(),
            "127.0.0.1:1".into(),
            "--empreinte-tls".into(),
            "0".repeat(64),
            "--registre".into(),
            registry.display().to_string(),
        ])
        .expect("erreur de configuration codée");
        assert_eq!(code, 4);
        assert_eq!(
            std::fs::read(&registry).expect("registre relu"),
            contenu.as_bytes()
        );
        std::fs::remove_dir_all(dir).expect("nettoyage fixture");
    }

    #[test]
    fn secrets_courts_sont_masques_sans_corrompre_cles_ou_empreintes() {
        let json = r#"{"a":"cle","password":"a","nom":"route-a","empreinte":"12abcdef"}"#;
        let sortie = masquer_json_courts(&masquer_json_courts(json, "a"), "12");
        assert!(sortie.contains(r#""a":"cle""#));
        assert!(sortie.contains(r#""password":"***""#));
        assert!(sortie.contains(r#""nom":"route-a""#));
        assert!(sortie.contains(r#""empreinte":"12abcdef""#));
    }

    #[tokio::test]
    async fn capacites_perdues_apres_audit_rendent_code_4_sans_sorties() {
        let initiales: Result<Result<Vec<String>, ()>, tokio::time::error::Elapsed> =
            Ok(Ok(Vec::new()));
        assert!(matches!(initiales, Ok(Ok(_))));
        let capacites_apres = tokio::time::timeout(
            std::time::Duration::ZERO,
            std::future::pending::<Result<Vec<String>, ()>>(),
        )
        .await;
        let dir = std::env::temp_dir().join(format!(
            "nos-conformite-caps-apres-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("dossier fixture");
        let registre = dir.join("registre.yaml");
        let contenu = "registre signé préexistant".as_bytes();
        std::fs::write(&registre, contenu).expect("registre initial");
        let rapport = dir.join("rapport");
        let mut ecritures = 0;
        let code = si_sonde_disponible_apres_audit(capacites_apres, || {
            ecritures += 1;
            ecrire_rapports(&rapport, "{}", "rapport")?;
            std::fs::write(&registre, "modifié").map_err(|e| ErreurTestkit::Io {
                chemin: registre.display().to_string(),
                raison: e.to_string(),
            })?;
            Ok(0)
        })
        .expect("code du binaire");
        assert_eq!(code, 4);
        assert_eq!(ecritures, 0);
        assert_eq!(std::fs::read(&registre).expect("registre relu"), contenu);
        assert!(!rapport.exists());
        std::fs::remove_dir_all(dir).expect("nettoyage");
    }
}
