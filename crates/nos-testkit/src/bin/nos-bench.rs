//! Runs the performance measurements and detects regressions of more than 5%.
//!
//! ```text
//! nos-bench (--petit|--gros) [--scenarios <fichier>] [--sortie <fichier>]
//!           [--reference <fichier>] [--machine <nom>] [--commit <sha>]
//! ```
//!
//! Exit codes: 0 no regression (or no reference), 1 regression of more than 5%, 2 usage or
//! runtime error, 3 incompatible reference (other machine, other profile or different units).

use std::process::ExitCode;

use nos_testkit::bench::launch_command;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = match std::env::current_dir() {
        Ok(folder) => folder,
        Err(e) => {
            eprintln!("nos-bench: current directory unreadable: {e}");
            return ExitCode::from(2);
        }
    };
    let output = launch_command(&args, &root, std::env::var("NOS_BENCH_MACHINE").ok()).await;
    print!("{}", output.standard);
    eprint!("{}", output.error);
    ExitCode::from(output.code)
}
