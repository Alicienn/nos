//! Binaire du serveur NOS : démarre la bibliothèque `nos_server`.

use std::process::ExitCode;

// La bibliothèque porte les modules ; le binaire ne fait que la lancer (squelette : rien à lancer encore).
use nos_server as _;

fn main() -> ExitCode {
    eprintln!("nos-server : pas encore implémenté");
    ExitCode::from(2)
}
