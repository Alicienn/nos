//! Lance les mesures de performance et détecte les reculs de plus de 5 %.
//!
//! ```text
//! nos-bench (--petit|--gros) [--scenarios <fichier>] [--sortie <fichier>]
//!           [--reference <fichier>] [--machine <nom>] [--commit <sha>]
//! ```
//!
//! Codes de output : 0 none recul (or none_one référence), 1 recul de more de 5 %, 2 usage or
//! error d'exécution, 3 référence incompatible (other machine, other profile or unités différentes).

use std::process::ExitCode;

use nos_testkit::bench::launch_command;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = match std::env::current_dir() {
        Ok(folder) => folder,
        Err(e) => {
            eprintln!("nos-bench : dossier courant illisible : {e}");
            return ExitCode::from(2);
        }
    };
    let output = launch_command(&args, &root, std::env::var("NOS_BENCH_MACHINE").ok()).await;
    print!("{}", output.standard);
    eprint!("{}", output.error);
    ExitCode::from(output.code)
}
