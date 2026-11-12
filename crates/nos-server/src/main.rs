//! Point d'entrée du binaire `nos-server` pour les commandes J1.

use std::process::ExitCode;

use nos_north::commandes::{
    aide_j2, aide_services, est_commande_service, executer_j2, executer_services,
};
use nos_server::{assemblage::Serveur, config, observabilite};

#[tokio::main]
async fn main() -> ExitCode {
    match lancer().await {
        Ok(code) => ExitCode::from(code),
        Err(erreur) => {
            eprintln!("erreur : {erreur:#}");
            ExitCode::from(2)
        }
    }
}

async fn lancer() -> anyhow::Result<u8> {
    observabilite::installer()?;
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    if matches!(
        arguments.first().map(String::as_str),
        Some("--help" | "-h" | "aide")
    ) && arguments.len() == 1
    {
        println!("{}{}", aide_j2(), aide_j3());
        return Ok(0);
    }
    let (configuration, commande) = config::charger_j2(&arguments)?;
    if configuration.otlp.is_some() {
        anyhow::bail!(
            "l'export OTLP est reporté hors J2 par le contrat WP203 final; aucun SDK OTLP n'est déclaré pour nos-server"
        );
    }
    if matches!(
        commande.first().map(String::as_str),
        Some("--help" | "-h" | "aide")
    ) && commande.len() == 1
    {
        println!("{}{}", aide_j2(), aide_j3());
        return Ok(0);
    }
    let service = est_commande_service(&commande);
    let mut configuration_serveur = configuration.clone();
    if !service {
        configuration_serveur.paquets = None;
        configuration_serveur.substitut = None;
    }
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
    if matches!(commande.first().map(String::as_str), Some("transaction"))
        && matches!(
            commande.get(1).map(String::as_str),
            Some("plan" | "appliquer")
        )
    {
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
