mod common;

use common::{copy_fixture, run, text, write};

fn check(root: &std::path::Path, glossary: &str) -> std::process::Output {
    write(root.join("glossary.tsv"), glossary);
    run(
        &[
            "check-collisions",
            "--root",
            root.to_str().expect("root"),
            "--glossary",
            "glossary.tsv",
        ],
        root,
    )
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_duplicate_key_c1() {
    let fixture = copy_fixture("mini");
    let output = check(fixture.path(), "name\tlabel\tfield\nname\ttitle\tfield\n");
    assert_eq!(
        output.status.code(),
        Some(1),
        "duplicate glossary key accepted"
    );
    assert!(
        text(&output.stdout).contains("C1"),
        "C1 rule missing from output"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_keyword_target_c2() {
    let fixture = copy_fixture("mini");
    let output = check(fixture.path(), "state\tmatch\tfield\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stdout).contains("C2"),
        "keyword collision should cite C2"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_same_scope_c3() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "struct S { first: u8, second: u8 }\n",
    );
    let output = check(
        fixture.path(),
        "first\tvalue\tfield\nsecond\tvalue\tfield\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stdout).contains("C3") && text(&output.stdout).contains("S"),
        "C3 should identify the containing type: {}",
        text(&output.stdout)
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_against_existing_english_name_c3() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "struct S { first: u8, value: u8 }\n",
    );
    let output = check(fixture.path(), "first\tvalue\tfield\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stdout).contains("C3"),
        "existing field collision not detected"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_same_name_in_different_scopes_is_allowed() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "struct A { first: u8 } struct B { second: u8 }\n",
    );
    let output = check(
        fixture.path(),
        "first\tvalue\tfield\nsecond\tvalue\tfield\n",
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "independent scopes should be allowed: {}",
        text(&output.stdout)
    );
    assert!(text(&output.stdout).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_chain_c4() {
    let fixture = copy_fixture("mini");
    let output = check(
        fixture.path(),
        "first\tsecond\tfield\nsecond\tthird\tfield\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stdout).contains("C4"),
        "rename chain was not reported"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_case_mismatch_c5() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "struct EtatEquipement;\n",
    );
    let output = check(fixture.path(), "EtatEquipement\tdevice_state\tstruct\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        text(&output.stdout).contains("C5"),
        "case mismatch should cite C5"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_collisions_clean_glossary_exits_0_with_empty_output() {
    let fixture = copy_fixture("mini");
    let output = check(fixture.path(), "first\tvalue\tfield\n");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).is_empty(),
        "clean glossary produced collision rows"
    );
}
