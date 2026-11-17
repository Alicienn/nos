mod common;

use common::{copy_fixture, run, text, write};

fn inspect(root: &std::path::Path, source: &str, glossary: &str) -> std::process::Output {
    write(root.join("src/lib.rs"), source);
    write(root.join("glossary.tsv"), glossary);
    run(
        &[
            "serde-keys",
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
fn nr_serde_keys_field_without_attribute() {
    let fixture = copy_fixture("mini");
    let output = inspect(
        fixture.path(),
        "#[derive(serde::Deserialize)] struct S { old_key: String }\n",
        "old_key\tnew_key\tfield\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).contains("old_key") && text(&output.stdout).contains("new_key"),
        "serde field key missing"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_serde_keys_rename_all_kebab_and_camel() {
    let fixture = copy_fixture("mini");
    let source = "#[derive(Serialize)] #[serde(rename_all = \"kebab-case\")] struct K { new_key: u8 } #[derive(Deserialize)] #[serde(rename_all = \"camelCase\")] struct C { new_key: u8 }\n";
    let output = inspect(fixture.path(), source, "new_key\tnew_value\tfield\n");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).contains("rename_all:kebab-case")
            && text(&output.stdout).contains("rename_all:camelCase"),
        "rename_all source style missing: {}",
        text(&output.stdout)
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_serde_keys_variant_keys() {
    let fixture = copy_fixture("mini");
    let output = inspect(
        fixture.path(),
        "#[derive(Serialize)] enum E { OldState }\n",
        "OldState\tNewState\tvariant\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).contains("variant") && text(&output.stdout).contains("OldState"),
        "variant key missing"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_serde_keys_explicit_rename_is_flagged_and_key_unchanged() {
    let fixture = copy_fixture("mini");
    let output = inspect(
        fixture.path(),
        "#[derive(Serialize)] struct S { #[serde(rename = \"fixed\")] old_key: u8 }\n",
        "old_key\tnew_key\tfield\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).contains("rename:fixed") && text(&output.stdout).contains("fixed"),
        "explicit key should be preserved and reported"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_serde_keys_ignores_types_without_serde_derive() {
    let fixture = copy_fixture("mini");
    let output = inspect(
        fixture.path(),
        "struct Plain { old_key: u8 }\n",
        "old_key\tnew_key\tfield\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stdout).is_empty(),
        "non-serde type yielded serde keys"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_serde_keys_lists_manual_impls_on_stderr() {
    let fixture = copy_fixture("mini");
    let output = inspect(
        fixture.path(),
        "struct ManualType; impl Serialize for ManualType { fn serialize<S>(&self, s: S) -> Result<S::Ok, S::Error> where S: serde::Serializer { s.serialize_unit() } }\n",
        "ManualType\tManualType\ttype\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stderr).contains("ManualType"),
        "manual serde implementation was not listed"
    );
}
