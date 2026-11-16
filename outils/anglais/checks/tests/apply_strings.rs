pub mod common;
use common::{extracted_row, project, run, stdout, write_file};
use std::fs;

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_replaces_each_location() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = \"Old phrase\"; let _ = \"Old phrase\"; }\n",
    );
    let row = extracted_row(dir.path(), "Old phrase", "New phrase", &[]);
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    let output = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    let result = fs::read_to_string(dir.path().join("src/lib.rs")).unwrap();
    assert!(
        output.status.success()
            && result.matches("New phrase").count() == 2
            && result.contains("fn f()")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_keeps_literal_form_raw_and_escapes() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r##"fn f() { let _ = r#"old raw"#; let _ = "old escaped"; }"##,
    );
    let raw_row = extracted_row(dir.path(), "old raw", "new \"raw\"", &[]);
    let escaped_row = extracted_row(dir.path(), "old escaped", "path \\\\ value", &[]);
    write_file(
        dir.path(),
        "strings.tsv",
        &format!("{raw_row}\n{escaped_row}\n"),
    );
    let output = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    let result = fs::read_to_string(dir.path().join("src/lib.rs")).unwrap();
    assert!(
        output.status.success()
            && result.contains("r##\"new \"raw\"\"##")
            && result.contains("path \\\\ value")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_refuses_stale_table_and_writes_nothing() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = \"Original\"; }\n",
    );
    let row = extracted_row(dir.path(), "Original", "Updated", &[]);
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = \"Changed\"; }\n",
    );
    let before = fs::read(dir.path().join("src/lib.rs")).unwrap();
    let output = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(dir.path().join("src/lib.rs")).unwrap(), before);
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_skips_empty_translation_unless_require_all() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = \"Keep phrase\"; }\n",
    );
    let row = extracted_row(dir.path(), "Keep phrase", "", &[]);
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    let normal = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    let strict = run(
        &["apply-strings", "--table", "strings.tsv", "--require-all"],
        dir.path(),
    );
    assert!(
        normal.status.success() && strict.status.code() == Some(1) && stdout(&normal).is_empty()
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_refuses_rows_that_fail_check_table() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = format!(\"Hello {}\", name); }\n",
    );
    let row = extracted_row(dir.path(), "Hello {}", "Bonjour", &[]);
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    let before = fs::read(dir.path().join("src/lib.rs")).unwrap();
    let output = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read(dir.path().join("src/lib.rs")).unwrap(), before);
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_rewrites_data_value_on_its_line() {
    let dir = project();
    write_file(dir.path(), "settings.yml", "label: Old value\n");
    let row = extracted_row(
        dir.path(),
        "Old value",
        "New value",
        &["--data", "settings.yml"],
    );
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    let output = run(&["apply-strings", "--table", "strings.tsv"], dir.path());
    assert!(
        output.status.success()
            && fs::read_to_string(dir.path().join("settings.yml")).unwrap() == "label: New value\n"
    );

    let repeated = project();
    write_file(
        repeated.path(),
        "settings.yml",
        "label: Old value Old value\n",
    );
    let repeated_row = extracted_row(
        repeated.path(),
        "Old value",
        "New value",
        &["--data", "settings.yml"],
    );
    write_file(repeated.path(), "strings.tsv", &format!("{repeated_row}\n"));
    let ambiguous = run(
        &["apply-strings", "--table", "strings.tsv"],
        repeated.path(),
    );
    assert_eq!(ambiguous.status.code(), Some(1));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_apply_strings_dry_run_writes_nothing() {
    let dir = project();
    write_file(dir.path(), "src/lib.rs", "fn f() { let _ = \"Old\"; }\n");
    let row = extracted_row(dir.path(), "Old", "New", &[]);
    write_file(dir.path(), "strings.tsv", &format!("{row}\n"));
    let before = fs::read(dir.path().join("src/lib.rs")).unwrap();
    let output = run(
        &["apply-strings", "--table", "strings.tsv", "--dry-run"],
        dir.path(),
    );
    assert!(output.status.success() && fs::read(dir.path().join("src/lib.rs")).unwrap() == before);
}
