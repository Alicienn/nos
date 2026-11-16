mod common;

use common::{copy_fixture, run, text, write};
use std::fs;

fn rewrite(root: &std::path::Path, serde: &str, extra: &[&str]) -> std::process::Output {
    write(root.join("serde-keys.tsv"), serde);
    let mut args = vec![
        "rewrite-data",
        "--root",
        root.to_str().expect("root"),
        "--serde-keys",
        "serde-keys.tsv",
        "--files",
        "data/*",
    ];
    args.extend_from_slice(extra);
    run(&args, root)
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_yaml_keys_keep_comments_and_order() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.yaml\tS\tfield\told_key\tnew_key\told_key\tnew_key\tident\tDeserialize\n",
        &[],
    );
    let yaml = fs::read_to_string(fixture.path().join("data/config.yaml")).expect("read yaml");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        yaml.starts_with("# Preserve this comment\nnew_key: value\nother: old_key"),
        "YAML trivia/order changed: {yaml}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_json_keys() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.json\tS\tfield\told_key\tnew_key\told_key\tnew_key\tident\tDeserialize\n",
        &[],
    );
    let json = fs::read_to_string(fixture.path().join("data/config.json")).expect("read JSON");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        json.contains("\"new_key\":\"old_key\"") && json.contains("\"other\":\"value\""),
        "JSON value changed with its key: {json}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_toml_keys() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.toml\tS\tfield\told_key\tnew_key\told_key\tnew_key\tident\tDeserialize\n",
        &[],
    );
    let toml = fs::read_to_string(fixture.path().join("data/config.toml")).expect("read TOML");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        toml.contains("new_key =") && toml.contains("[new_key.child]"),
        "TOML keys or table path unchanged: {toml}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_does_not_touch_values_without_flag() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.yaml\tS\tvariant\told_key\tnew_key\told_key\tnew_key\tident\tSerialize\n",
        &[],
    );
    let yaml = fs::read_to_string(fixture.path().join("data/config.yaml")).expect("read YAML");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        yaml.contains("other: old_key"),
        "scalar value changed without --values"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_values_flag_rewrites_variant_scalars() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.yaml\tS\tvariant\told_key\tnew_key\told_key\tnew_key\tident\tSerialize\n",
        &["--values"],
    );
    let yaml = fs::read_to_string(fixture.path().join("data/config.yaml")).expect("read YAML");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        yaml.contains("other: new_key"),
        "variant scalar was not rewritten with --values"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_ambiguous_key_is_listed_and_skipped() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.yaml\tS\tfield\ta\tb\told_key\tnew_key\tident\tDeserialize\nconfig.yaml\tS\tfield\tc\td\told_key\tother_key\tident\tDeserialize\n",
        &[],
    );
    let yaml = fs::read_to_string(fixture.path().join("data/config.yaml")).expect("read YAML");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        yaml.contains("old_key: value") && text(&output.stderr).contains("old_key"),
        "ambiguous key changed or was not reported"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_rewrite_data_report_has_file_line_kind_old_new() {
    let fixture = copy_fixture("data");
    let output = rewrite(
        fixture.path(),
        "config.yaml\tS\tfield\told_key\tnew_key\told_key\tnew_key\tident\tDeserialize\n",
        &["--report", "report.tsv"],
    );
    let report = fs::read_to_string(fixture.path().join("report.tsv")).expect("read report");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        report.contains("config.yaml:")
            && report.contains("key")
            && report.contains("old_key")
            && report.contains("new_key"),
        "rewrite report lacks required columns: {report}"
    );
}
