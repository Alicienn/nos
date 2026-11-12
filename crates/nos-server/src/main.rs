//! Point d'entrée du binaire `nos-server` pour les commandes J1.

use std::process::ExitCode;

use nos_north::commandes::{aide, executer};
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
        println!("{}", aide());
        return Ok(0);
    }
    let (configuration, commande) = config::charger(&arguments)?;
    if matches!(
        commande.first().map(String::as_str),
        Some("--help" | "-h" | "aide")
    ) && commande.len() == 1
    {
        println!("{}", aide());
        return Ok(0);
    }
    let serveur = Serveur::ouvrir(&configuration)?;
    let mut sortie = std::io::stdout().lock();
    let mut erreurs = std::io::stderr().lock();
    let code = executer(commande, &serveur, &mut sortie, &mut erreurs).await;
    Ok(code.valeur())
}
