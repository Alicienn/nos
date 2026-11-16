mod common;

use common::{copy_fixture, run, text, write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

// exigence: BRIEF-PROD-9
#[test]
fn nr_cli_unknown_subcommand_exits_2() {
    let fixture = copy_fixture("mini");
    let output = run(&["unknown-command"], fixture.path());
    assert_eq!(output.status.code(), Some(2));
    assert!(
        text(&output.stderr).to_lowercase().contains("usage"),
        "usage help missing from stderr"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_cli_malformed_glossary_exits_2_with_line_number() {
    let fixture = copy_fixture("mini");
    write(fixture.path().join("bad.tsv"), "only_one_column\n");
    let output = run(
        &[
            "check-collisions",
            "--root",
            fixture.path().to_str().expect("root"),
            "--glossary",
            "bad.tsv",
        ],
        fixture.path(),
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(
        text(&output.stderr).contains("bad.tsv") && text(&output.stderr).contains("1"),
        "malformed glossary error lacks path/line"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_cli_format_json_output_is_valid_json() {
    let fixture = copy_fixture("mini");
    let output = run(
        &[
            "inventory",
            "--root",
            fixture.path().to_str().expect("root"),
            "--format",
            "json",
        ],
        fixture.path(),
    );
    let parsed: Result<serde_json::Value, _> = serde_json::from_slice(&output.stdout);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        parsed.is_ok(),
        "JSON output is invalid: {}",
        text(&output.stdout)
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_cli_wrapper_script_exists_and_is_executable() {
    let wrapper = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("anglais directory")
        .join("bin/rename.sh");
    let metadata = std::fs::metadata(&wrapper);
    assert!(
        metadata.is_ok(),
        "rename wrapper missing at {}",
        wrapper.display()
    );
    #[cfg(unix)]
    assert_ne!(
        metadata.expect("wrapper metadata").permissions().mode() & 0o111,
        0,
        "rename wrapper is not executable"
    );
    #[cfg(not(unix))]
    assert!(Path::new(&wrapper).is_file());
}
