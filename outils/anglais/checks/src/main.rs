mod apply_strings;
mod check_table;
mod cli;
mod comments_only;
mod extract;
mod french;
mod literals;
mod scan;
mod substrings;
mod tsv;

fn main() {
    let code = match cli::run(std::env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            if error.contains("cannot read")
                || error.contains("cannot write")
                || error.starts_with("git ")
            {
                4
            } else if error.contains(".rs:") {
                3
            } else {
                2
            }
        }
    };
    std::process::exit(code);
}
