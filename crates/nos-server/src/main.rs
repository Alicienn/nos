//! Point d'entrée du binaire `nos-server` pour les commandes J1.

use std::process::ExitCode;

use nos_north::commandes::{
    aide_j2, aide_services, est_commande_service, executer_j2, executer_services,
};
use nos_server::{assemblage::Serveur, config, observabilite};

#[tokio::main]
async fn main() -> ExitCode {
    ExitCode::from(code_sortie(lancer().await))
}

fn code_sortie(resultat: anyhow::Result<u8>) -> u8 {
    match resultat {
        Ok(code) => code,
        Err(erreur) => {
            eprintln!("erreur : {erreur:#}");
            2
        }
    }
}

async fn lancer() -> anyhow::Result<u8> {
    observabilite::installer()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    lancer_avec(arguments).await
}

async fn lancer_avec(arguments: Vec<String>) -> anyhow::Result<u8> {
    let Some((configuration, commande)) = preparer_commande(&arguments)? else {
        println!("{}{}", aide_j2(), aide_j3());
        return Ok(0);
    };
    let service = est_commande_service(&commande);
    let configuration_serveur = configuration_pour_serveur(&configuration, service);
    let serveur = Serveur::ouvrir(&configuration_serveur)?;
    let _serveur_metriques = if let Some(adresse) = configuration.metriques {
        Some(observabilite::servir_metriques(adresse).await?)
    } else {
        None
    };
    let mut sortie = std::io::stdout().lock();
    let mut erreurs = std::io::stderr().lock();
    let debut_commande = std::time::Instant::now();
    let code = tokio::select! {
        code = executer_commande(&commande, &serveur, &mut sortie, &mut erreurs) => code,
        signal = attendre_termination() => {
            signal?;
            eprintln!("arrêt demandé ; si l'effet de la transaction est incertain, lancer `transaction reprendre`");
            130
        }
    };
    if est_transaction_mesuree(&commande) {
        observabilite::observer_transaction_j2(code == 0, debut_commande.elapsed());
    }
    if let Some(chemin) = configuration.metriques_fichier.as_ref() {
        let instances = if service {
            match serveur.instances_services_actives() {
                Ok(instances) => instances,
                Err(erreur) => {
                    tracing::warn!(erreur = %erreur, "impossible de calculer les métriques des instances de service");
                    Default::default()
                }
            }
        } else {
            Default::default()
        };
        if let Err(erreur) = observabilite::ecrire_metriques_services(chemin, &instances) {
            tracing::warn!(erreur = %erreur, "impossible d'écrire le fichier de métriques");
        }
    }
    Ok(code)
}

fn preparer_commande(
    arguments: &[String],
) -> anyhow::Result<Option<(config::Configuration, Vec<String>)>> {
    if aide_seule(arguments) {
        return Ok(None);
    }
    let (configuration, commande) = config::charger_j2(arguments)?;
    if configuration.otlp.is_some() {
        anyhow::bail!(
            "l'export OTLP est reporté hors J2 par le contrat WP203 final; aucun SDK OTLP n'est déclaré pour nos-server"
        );
    }
    if aide_seule(&commande) {
        return Ok(None);
    }
    Ok(Some((configuration, commande)))
}

fn aide_seule(arguments: &[String]) -> bool {
    matches!(
        arguments.first().map(String::as_str),
        Some("--help" | "-h" | "aide")
    ) && arguments.len() == 1
}

fn configuration_pour_serveur(
    configuration: &config::Configuration,
    service: bool,
) -> config::Configuration {
    let mut resultat = configuration.clone();
    if !service {
        resultat.paquets = None;
        resultat.substitut = None;
    }
    resultat
}

fn est_transaction_mesuree(commande: &[String]) -> bool {
    matches!(commande.first().map(String::as_str), Some("transaction"))
        && matches!(
            commande.get(1).map(String::as_str),
            Some("plan" | "appliquer")
        )
}

async fn executer_commande(
    commande: &[String],
    serveur: &Serveur,
    sortie: &mut impl std::io::Write,
    erreurs: &mut impl std::io::Write,
) -> u8 {
    if est_commande_service(commande) {
        let operation = commande.get(1).map(String::as_str).unwrap_or("aide");
        let point = commande.get(2).map(String::as_str).unwrap_or("-");
        let span = observabilite::span_service(operation, point);
        use tracing::Instrument;
        async {
            executer_services(commande, serveur, sortie, erreurs)
                .await
                .valeur()
        }
        .instrument(span)
        .await
    } else {
        executer_j2(commande, serveur, sortie, erreurs)
            .await
            .valeur()
    }
}

fn aide_j3() -> String {
    format!(
        "\nOptions J3 :\n  --paquets <dossier>   Charger les paquets de services au démarrage\n  --substitut <fichier> Charger le substitut déclaratif de services\n\n{}",
        aide_services()
    )
}

async fn attendre_termination() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            resultat = tokio::signal::ctrl_c() => resultat?,
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn args(elements: &[&str]) -> Vec<String> {
        elements
            .iter()
            .map(|element| (*element).to_owned())
            .collect()
    }

    #[test]
    fn aide_est_reconnue_seulement_seule() {
        assert!(aide_seule(&args(&["--help"])));
        assert!(aide_seule(&args(&["-h"])));
        assert!(aide_seule(&args(&["aide"])));
        assert!(!aide_seule(&args(&["--help", "service"])));
        assert!(!aide_seule(&[]));
        let texte = aide_j3();
        assert!(texte.contains("--paquets"));
        assert!(texte.contains("service re-deploy"));
    }

    #[test]
    fn preparation_lit_les_options_et_propage_les_erreurs_de_configuration() {
        let chemin = std::env::temp_dir().join(format!("nos-main-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&chemin);
        std::fs::create_dir_all(&chemin).expect("dossier temporaire créé");
        let options = args(&[
            "--paquets",
            chemin.to_str().expect("chemin UTF-8"),
            "--donnees",
            "/tmp/nos-main-data",
            "service",
            "lister",
        ]);
        let Some((configuration, commande)) = preparer_commande(&options).expect("options valides")
        else {
            panic!("une commande service doit continuer le démarrage");
        };
        assert_eq!(configuration.paquets, Some(chemin.clone()));
        assert_eq!(configuration.donnees, PathBuf::from("/tmp/nos-main-data"));
        assert_eq!(commande, args(&["service", "lister"]));
        assert!(preparer_commande(&args(&["--paquets"])).is_err());
        assert!(
            preparer_commande(&args(&["--otlp", "https://collector.example", "aide"])).is_err()
        );
        assert!(
            preparer_commande(&args(&["--help"]))
                .expect("aide avant configuration")
                .is_none()
        );
        assert!(
            preparer_commande(&args(&["--donnees", "/tmp/nos-main-help", "aide"]))
                .expect("aide après configuration")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(chemin);
    }

    #[test]
    fn choix_de_configuration_et_mesure_de_commande_respectent_le_type_de_commande() {
        let configuration = config::Configuration {
            paquets: Some(PathBuf::from("paquets")),
            substitut: Some(PathBuf::from("substitut.yaml")),
            ..config::Configuration::default()
        };
        let services = configuration_pour_serveur(&configuration, true);
        assert_eq!(services.paquets, configuration.paquets);
        assert_eq!(services.substitut, configuration.substitut);
        let j2 = configuration_pour_serveur(&configuration, false);
        assert_eq!(j2.paquets, None);
        assert_eq!(j2.substitut, None);
        assert!(est_transaction_mesuree(&args(&["transaction", "plan"])));
        assert!(est_transaction_mesuree(&args(&[
            "transaction",
            "appliquer",
            "1"
        ])));
        assert!(!est_transaction_mesuree(&args(&["transaction", "lister"])));
        assert!(!est_transaction_mesuree(&args(&["service", "lister"])));
    }

    #[test]
    fn resultat_de_lancement_devient_le_code_de_processus_attendu() {
        assert_eq!(code_sortie(Ok(0)), 0);
        assert_eq!(code_sortie(Ok(130)), 130);
        assert_eq!(code_sortie(Err(anyhow::anyhow!("échec config"))), 2);
    }

    #[tokio::test]
    async fn demarre_service_lister_sans_paquets() {
        let racine = std::env::temp_dir().join(format!("nos-main-lister-{}", std::process::id()));
        let paquets = racine.join("paquets");
        let profils = racine.join("profils");
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&paquets).expect("dossier de paquets vide créé");
        std::fs::create_dir_all(&profils).expect("dossier de profils vide créé");
        let arguments = args(&[
            "--donnees",
            racine.join("donnees").to_str().expect("chemin UTF-8"),
            "--cache-schemas",
            racine.join("cache").to_str().expect("chemin UTF-8"),
            "--profils",
            profils.to_str().expect("chemin UTF-8"),
            "--paquets",
            paquets.to_str().expect("chemin UTF-8"),
            "service",
            "lister",
        ]);
        let resultat = lancer_avec(arguments).await;
        assert_eq!(resultat.expect("le démarrage sans paquet réussit"), 0);
        let _ = std::fs::remove_dir_all(racine);
    }

    #[tokio::test]
    async fn commandes_ecrivent_les_metriques_et_routent_j2() {
        let racine = std::env::temp_dir().join(format!("nos-main-metrics-{}", std::process::id()));
        let profils = racine.join("profils");
        let _ = std::fs::remove_dir_all(&racine);
        std::fs::create_dir_all(&profils).expect("dossier de profils vide créé");
        let metriques = racine.join("metrics.prom");
        let base = [
            "--donnees".to_owned(),
            racine.join("donnees").to_string_lossy().into_owned(),
            "--cache-schemas".to_owned(),
            racine.join("cache").to_string_lossy().into_owned(),
            "--profils".to_owned(),
            profils.to_string_lossy().into_owned(),
            "--metriques-fichier".to_owned(),
            metriques.to_string_lossy().into_owned(),
        ];
        let mut service = base.to_vec();
        service.extend(args(&["--metriques", "127.0.0.1:0", "service", "lister"]));
        assert_eq!(
            lancer_avec(service).await.expect("service lister exécuté"),
            0
        );
        let texte = std::fs::read_to_string(&metriques).expect("fichier de métriques service créé");
        assert!(texte.contains("nos_transactions_total"));
        assert!(!texte.contains("nos_services_instances_actives"));

        let mut transaction = base.to_vec();
        transaction.extend(args(&["transaction", "plan"]));
        let code = lancer_avec(transaction)
            .await
            .expect("une commande transaction invalide renvoie un code");
        assert_ne!(code, 0);
        let texte = std::fs::read_to_string(&metriques).expect("fichier J2 réécrit");
        assert!(texte.contains("nos_transactions_total"));
        let _ = std::fs::remove_dir_all(racine);
    }
}
