pub mod common;
use common::{project, run, stdout, table};

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_r1_format_markers_must_match() {
    let dir = project();
    table(
        dir.path(),
        "Value {}\tValue\tformat\t\nName {name}\tName {other}\tformat\t\nOpen {{ brace\tOpen { brace\tformat\t\n",
    );
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    let result = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(result.matches("R1").count() >= 3);
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_r1_accepts_reordered_named_markers() {
    let dir = project();
    table(dir.path(), "{a} then {b}\t{b} after {a}\tformat\t\n");
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_r2_r3_newlines_and_edge_spaces() {
    let dir = project();
    table(
        dir.path(),
        "first\\nsecond\tfirst second\t\t\n leading\tleading\t\t\ntrailing \ttrailing\t\t\n",
    );
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    let result = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(result.contains("R2") && result.contains("R3"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_r4_backticks_options_and_placeholders_preserved() {
    let dir = project();
    table(
        dir.path(),
        "Use `device`, --force and <path>\tUse device and force\t\t\n",
    );
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("R4"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_r5_tabs_are_rejected() {
    let dir = project();
    table(dir.path(), "A value\tA\\tvalue\t\t\n");
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("R5"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_check_table_accepts_clean_table_with_empty_translations() {
    let dir = project();
    table(dir.path(), "A clean phrase\t\t\t\n");
    let output = run(&["check-table", "--table", "strings.tsv"], dir.path());
    assert!(output.status.success() && stdout(&output).is_empty());
}
