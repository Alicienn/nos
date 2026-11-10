//! Serveur NOS : assemblage des modules, configuration, observabilité, cluster, mise à jour.

mod assemblage;
mod cluster;
mod config;
mod mise_a_jour;
mod observabilite;

use std::process::ExitCode;

fn main() -> ExitCode {
    eprintln!("nos-server : pas encore implémenté");
    ExitCode::from(2)
}
