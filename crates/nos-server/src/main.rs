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
    let (configuration, commande) = config::charger(&arguments)?;
    if commande.is_empty()
        || commande[0] == "--help"
        || commande[0] == "-h"
        || commande[0] == "aide"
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
