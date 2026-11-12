//! Point d'entrée du binaire `nos-server` pour les commandes J1.

use std::process::ExitCode;

use nos_north::commandes::{aide_j2, executer_j2};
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
        println!("{}", aide_j2());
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
        println!("{}", aide_j2());
        return Ok(0);
    }
    let serveur = Serveur::ouvrir(&configuration)?;
    let _serveur_metriques = if let Some(adresse) = configuration.metriques {
        Some(observabilite::servir_metriques(adresse).await?)
    } else {
        None
    };
    let mut sortie = std::io::stdout().lock();
    let mut erreurs = std::io::stderr().lock();
    let code = tokio::select! {
        code = executer_j2(&commande, &serveur, &mut sortie, &mut erreurs) => code.valeur(),
        signal = attendre_termination() => {
            signal?;
            eprintln!("arrêt demandé ; si l'effet de la transaction est incertain, lancer `transaction reprendre`");
            130
        }
    };
    if let Some(chemin) = configuration.metriques_fichier.as_ref() {
        observabilite::ecrire_metriques(chemin)?;
    }
    Ok(code)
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
