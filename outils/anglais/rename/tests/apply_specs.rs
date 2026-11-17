mod common;

use common::{copy_fixture, run, text, write};
use std::fs;

fn run_specs(root: &std::path::Path, done: Option<&str>) -> std::process::Output {
    write(root.join("glossary.tsv"), "old_test\tnew_test\ttest\n");
    write(root.join("files.tsv"), "old/file.rs\tnew/file.rs\t\n");
    let mut args = vec![
        "apply",
        "--root",
        root.to_str().expect("root"),
        "--glossary",
        "glossary.tsv",
        "--files",
        "files.tsv",
        "--specs",
        "specs",
    ];
    if let Some(done) = done {
        args.extend_from_slice(&["--done", done]);
    }
    run(&args, root)
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_specs_rewrite_paths_in_unfinished_specs() {
    let fixture = copy_fixture("specs");
    let spec = fixture.path().join("specs/WP123.md");
    let output = run_specs(fixture.path(), None);
    let body = fs::read_to_string(spec).expect("read spec");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        body.contains("new/file.rs") && body.contains("new_test"),
        "spec was not processed: {body}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_specs_rewrite_test_names_in_done_when() {
    let fixture = copy_fixture("specs");
    let output = run_specs(fixture.path(), None);
    let body = fs::read_to_string(fixture.path().join("specs/WP123.md")).expect("read spec");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        body.contains("cargo test --test new_test"),
        "done_when target was not rewritten: {body}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_specs_skip_done_specs() {
    let fixture = copy_fixture("specs");
    write(fixture.path().join("done.txt"), "WP124\n");
    let before = fs::read(fixture.path().join("specs/WP124.md")).expect("read before");
    let output = run_specs(fixture.path(), Some("done.txt"));
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        fs::read(fixture.path().join("specs/WP124.md")).expect("read after"),
        before,
        "completed spec changed"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_specs_rewrite_verify_line_but_not_other_body_text() {
    let fixture = copy_fixture("specs");
    let output = run_specs(fixture.path(), None);
    let body = fs::read_to_string(fixture.path().join("specs/WP123.md")).expect("read spec");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        body.contains("Verify: cargo test --test new_test")
            && body.contains("Body text old/file.rs stays as written."),
        "Verify line or unrelated body text differs: {}",
        text(&output.stdout)
    );
}
