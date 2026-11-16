mod common;

use common::{copy_fixture, run, text, write};

fn rows(output: &std::process::Output) -> Vec<Vec<String>> {
    text(&output.stdout)
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

fn inventory(root: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let mut args = vec!["inventory", "--root", root.to_str().expect("root path")];
    args.extend_from_slice(extra);
    run(&args, root)
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_lists_declared_idents_with_kinds() {
    let fixture = copy_fixture("mini");
    let output = inventory(fixture.path(), &[]);
    let rows = rows(&output);
    for (ident, kind) in [
        ("Equipement", "struct"),
        ("EtatEquipement", "enum"),
        ("Actif", "variant"),
        ("nom", "field"),
        ("creer_equipement", "fn"),
        ("demarrer", "method"),
        ("NOMBRE_MAX", "const"),
        ("equipement", "mod"),
        ("GestionEquipement", "trait"),
        ("valeur_locale", "local"),
        ("largeur", "param"),
    ] {
        assert!(
            rows.iter()
                .any(|row| row.first().is_some_and(|name| name == ident)
                    && row.get(1).is_some_and(|kinds| kinds.contains(kind))),
            "missing {ident} as {kind}: {rows:?}"
        );
    }
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_marks_external_idents_as_ref() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("lexicon.tsv"),
        "equipement\tequipment\t\n",
    );
    let output = inventory(fixture.path(), &["--lexicon", "lexicon.tsv"]);
    let rows = rows(&output);
    assert!(
        rows.iter()
            .any(|row| row.first().is_some_and(|name| name == "Vec")
                && row.get(1).is_some_and(|kind| kind.contains("ref"))
                && row.get(4).is_some_and(|french| french != "yes")),
        "Vec must be external: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|row| row.first().is_some_and(|name| name == "println")
                && row.get(1).is_some_and(|kind| kind.contains("ref"))
                && row.get(4).is_some_and(|french| french != "yes")),
        "println must be external: {rows:?}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_sees_idents_inside_macro_invocations() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/macros.rs"),
        "pub fn uses_macro() { let macro_only_name = 1; let _ = vec![macro_only_name]; }\n",
    );
    write(
        fixture.path().join("lexicon.tsv"),
        "equipement\tequipment\t\n",
    );
    let output = inventory(fixture.path(), &[]);
    assert!(
        rows(&output).iter().any(|row| {
            row.first().is_some_and(|name| name == "macro_only_name")
                && row.get(2).is_some_and(|count| count == "2")
        }),
        "macro argument identifier missing"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_marks_french_idents_with_lexicon() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/names.rs"),
        "pub fn equipement_inconnu() {} pub fn unknown_device() {}\n",
    );
    write(
        fixture.path().join("lexicon.tsv"),
        "equipement\tequipment\t\ninconnu\tunknown\t\n",
    );
    let output = inventory(fixture.path(), &["--lexicon", "lexicon.tsv"]);
    let lines = rows(&output);
    assert!(
        lines.iter().any(
            |row| row.first().is_some_and(|name| name == "equipement_inconnu")
                && row.get(4).is_some_and(|value| value == "yes")
        ),
        "french classification missing: {lines:?}"
    );
    assert!(
        lines.iter().any(
            |row| row.first().is_some_and(|name| name == "unknown_device")
                && row.get(4).is_some_and(|value| value == "no")
        ),
        "english classification missing: {lines:?}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_same_flag_words_are_not_french() {
    let fixture = copy_fixture("mini");
    write(fixture.path().join("src/lib.rs"), "pub fn service() {}\n");
    write(
        fixture.path().join("lexicon.tsv"),
        "service\tservice\tsame\n",
    );
    let output = inventory(fixture.path(), &["--lexicon", "lexicon.tsv"]);
    assert!(
        rows(&output)
            .iter()
            .any(|row| row.first().is_some_and(|name| name == "service")
                && row.get(4).is_some_and(|value| value == "no")),
        "same lexicon word flagged French"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_words_splits_snake_and_camel_case() {
    let fixture = copy_fixture("mini");
    let output = inventory(fixture.path(), &["--words"]);
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("etat\t") && stdout.contains("equipement\t"),
        "word output lacks split identifiers: {stdout}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_paths_lists_files_and_dirs() {
    let fixture = copy_fixture("mini");
    let output = inventory(fixture.path(), &["--paths"]);
    let stdout = text(&output.stdout);
    assert!(
        stdout.contains("config/equipement.yaml") && stdout.contains("dir"),
        "paths omit data file or directory: {stdout}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_only_french_hides_ref_and_english() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/names.rs"),
        "pub fn equipement_inconnu() {} pub fn unknown_device() {}\n",
    );
    write(
        fixture.path().join("lexicon.tsv"),
        "equipement\tequipment\t\ninconnu\tunknown\t\n",
    );
    let output = inventory(
        fixture.path(),
        &["--lexicon", "lexicon.tsv", "--only-french"],
    );
    assert!(
        rows(&output)
            .iter()
            .any(|row| row.first().is_some_and(|name| name == "equipement_inconnu"))
            && !rows(&output)
                .iter()
                .any(|row| row.get(4).is_some_and(|value| value != "yes")
                    || row.get(1).is_some_and(|value| value.contains("ref"))),
        "non-French rows retained"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_output_is_sorted_and_stable() {
    let fixture = copy_fixture("mini");
    let first = inventory(fixture.path(), &[]);
    let second = inventory(fixture.path(), &[]);
    let lines: Vec<_> = text(&first.stdout).lines().collect();
    assert!(
        !lines.is_empty(),
        "inventory output must include discovered identifiers"
    );
    assert_eq!(
        first.stdout, second.stdout,
        "inventory output changed across runs"
    );
    assert!(
        lines.windows(2).all(|pair| pair[0] <= pair[1]),
        "inventory rows are not sorted: {lines:?}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_inventory_unparsable_file_exits_3_and_names_the_file() {
    let fixture = copy_fixture("mini");
    write(fixture.path().join("src/broken.rs"), "pub fn broken( {\n");
    let output = inventory(fixture.path(), &[]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "expected parse failure, stderr={}",
        text(&output.stderr)
    );
    assert!(
        text(&output.stderr).contains("broken.rs"),
        "error does not identify file"
    );
}
