pub mod common;
use common::{project, run, stdout, table};

// exigence: BRIEF-PROD-9
#[test]
fn nc_substrings_test_fragment_must_stay_inside_translated_message() {
    let dir = project();
    table(
        dir.path(),
        "connection test failed\tconnexion refusée\t\t\ntest\tessai\ttest\t\n",
    );
    let output = run(&["check-substrings", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("test"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_substrings_ok_when_fragment_translation_is_contained() {
    let dir = project();
    table(
        dir.path(),
        "connection failed\tconnexion failed\t\t\nconnection\tconnexion\ttest\t\n",
    );
    let output = run(&["check-substrings", "--table", "strings.tsv"], dir.path());
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_substrings_min_len_ignores_short_fragments() {
    let dir = project();
    table(
        dir.path(),
        "message\tmessage traduit\t\t\nage\tâge\ttest\t\n",
    );
    let output = run(
        &[
            "check-substrings",
            "--table",
            "strings.tsv",
            "--min-len",
            "4",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_substrings_data_rows_count_as_test_side() {
    let dir = project();
    table(
        dir.path(),
        "display message\tmessage affiché\t\t\nplay message\tmessage joué\tdata\t\n",
    );
    let output = run(&["check-substrings", "--table", "strings.tsv"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("play message"));
}
