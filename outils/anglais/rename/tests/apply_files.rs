mod common;

use common::{copy_fixture, run, text, write};
use std::fs;

fn apply_files(root: &std::path::Path, entries: &str) -> std::process::Output {
    write(root.join("glossary.tsv"), "");
    write(root.join("files.tsv"), entries);
    run(
        &[
            "apply",
            "--root",
            root.to_str().expect("root"),
            "--glossary",
            "glossary.tsv",
            "--files",
            "files.tsv",
        ],
        root,
    )
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_mod_file_and_declaration_together() {
    let fixture = copy_fixture("mini");
    let output = apply_files(fixture.path(), "src/equipement.rs\tsrc/device.rs\t\n");
    let lib = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read lib");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        lib.contains("mod device;") && fixture.path().join("src/device.rs").exists(),
        "module declaration and file did not move together"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_mod_directory_with_children() {
    let fixture = copy_fixture("mini");
    let output = apply_files(
        fixture.path(),
        "src/equipement.rs\tsrc/device.rs\t\nsrc/equipement/\tsrc/device/\t\n",
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        fixture.path().join("src/device/enfant.rs").exists(),
        "child file did not follow module directory"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_test_target_and_cargo_toml_entries() {
    let fixture = copy_fixture("mini");
    let output = apply_files(
        fixture.path(),
        "tests/cli_equipements.rs\ttests/cli_devices.rs\t\n",
    );
    let cargo = fs::read_to_string(fixture.path().join("Cargo.toml")).expect("read manifest");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        cargo.contains("cli_devices") && fixture.path().join("tests/cli_devices.rs").exists(),
        "test target metadata was not renamed"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_path_attribute_follows_renamed_file() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "#[path = \"old.rs\"] mod old;\n",
    );
    write(fixture.path().join("src/old.rs"), "pub fn old() {}\n");
    let output = apply_files(fixture.path(), "src/old.rs\tsrc/new.rs\t\n");
    let source = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("path = \"new.rs\"") && fixture.path().join("src/new.rs").exists(),
        "path attribute did not follow file"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_files_tsv_renames_data_files_and_rewrites_references() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "const PATH: &str = \"equipement.yaml\";\n",
    );
    write(
        fixture.path().join("config/ref.yaml"),
        "path: equipement.yaml\n",
    );
    write(fixture.path().join("script.sh"), "cat equipement.yaml\n");
    let output = apply_files(
        fixture.path(),
        "config/equipement.yaml\tconfig/device.yaml\t\n",
    );
    let yaml = fs::read_to_string(fixture.path().join("config/ref.yaml")).expect("read yaml");
    let shell = fs::read_to_string(fixture.path().join("script.sh")).expect("read shell");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        fixture.path().join("config/device.yaml").exists()
            && yaml.contains("device.yaml")
            && shell.contains("device.yaml"),
        "file references did not follow rename"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_files_alias_rewrites_module_names() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("config/ref.yaml"),
        "module: ex-reseau\n",
    );
    let output = apply_files(
        fixture.path(),
        "config/equipement.yaml\tconfig/device.yaml\tex-reseau->ex-network\n",
    );
    let yaml = fs::read_to_string(fixture.path().join("config/ref.yaml")).expect("read yaml");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        yaml.contains("ex-network"),
        "alias was not applied in text files"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_refuses_when_target_file_exists() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/device.rs"),
        "pub fn existing() {}\n",
    );
    let before = fs::read(fixture.path().join("src/equipement.rs")).expect("read source");
    let output = apply_files(fixture.path(), "src/equipement.rs\tsrc/device.rs\t\n");
    assert_eq!(
        output.status.code(),
        Some(1),
        "collision should be refused: {}",
        text(&output.stderr)
    );
    assert!(fixture.path().join("src/equipement.rs").exists());
    assert_eq!(
        fs::read(fixture.path().join("src/equipement.rs")).expect("read after"),
        before
    );
}
