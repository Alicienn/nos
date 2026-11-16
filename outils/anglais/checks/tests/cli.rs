pub mod common;
use common::{project, run, write_file};
use std::path::Path;

// exigence: BRIEF-PROD-9
#[test]
fn nc_cli_unknown_subcommand_exits_2() {
    let dir = project();
    let output = run(&["unknown-command"], dir.path());
    assert_eq!(output.status.code(), Some(2));
    assert!(common::stderr(&output).contains("unknown-command"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_cli_malformed_table_exits_2_with_line_number() {
    let dir = project();
    write_file(dir.path(), "strings.tsv", "one\ttwo\n");
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(2));
    assert!(common::stderr(&output).contains("1"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_cli_outputs_are_sorted_and_stable() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r#"fn f() { let _ = "bonjour"; let _ = "bonjour"; }"#,
    );
    let first = run(&["detect-french", "--scope", "strings"], dir.path());
    let second = run(&["detect-french", "--scope", "strings"], dir.path());
    assert_eq!(first.status.code(), Some(1));
    assert_eq!(first.stdout, second.stdout);
    assert!(
        String::from_utf8(first.stdout.clone())
            .unwrap()
            .contains("bonjour")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_cli_wrapper_script_exists_and_is_executable() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let script = root.join("outils/anglais/bin/english-check.sh");
    let metadata = std::fs::metadata(&script);
    assert!(metadata.is_ok_and(|file| file.is_file() && {
        use std::os::unix::fs::PermissionsExt;
        file.permissions().mode() & 0o111 != 0
    }));
}
