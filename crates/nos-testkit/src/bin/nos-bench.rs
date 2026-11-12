//! Lance les mesures de performance et détecte les reculs de plus de 5 %.
//!
//! ```text
//! nos-bench (--petit|--gros) [--scenarios <fichier>] [--sortie <fichier>]
//!           [--reference <fichier>] [--machine <nom>] [--commit <sha>]
//! ```
//!
//! Codes de sortie : 0 aucun recul (ou aucune référence), 1 recul de plus de 5 %, 2 usage ou
//! erreur d'exécution, 3 référence incompatible (autre machine, autre profil ou unités différentes).

use std::process::ExitCode;

use nos_testkit::bench::lancer_commande;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let racine = match std::env::current_dir() {
        Ok(dossier) => dossier,
        Err(e) => {
            eprintln!("nos-bench : dossier courant illisible : {e}");
            return ExitCode::from(2);
        }
    };
    let sortie = lancer_commande(&args, &racine, std::env::var("NOS_BENCH_MACHINE").ok()).await;
    print!("{}", sortie.standard);
    eprint!("{}", sortie.erreur);
    ExitCode::from(sortie.code)
}
