mod common;

use common::{copy_fixture, run, text, write};
use std::fs;

fn apply(root: &std::path::Path, glossary: &str, extra: &[&str]) -> std::process::Output {
    write(root.join("glossary.tsv"), glossary);
    let mut args = vec![
        "apply",
        "--root",
        root.to_str().expect("root"),
        "--glossary",
        "glossary.tsv",
    ];
    args.extend_from_slice(extra);
    run(&args, root)
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_declarations_and_uses() {
    let fixture = copy_fixture("mini");
    let output = apply(
        fixture.path(),
        "creer_equipement\tcreate_device\tfn\nEquipement\tDevice\tstruct\nnom\tname\tfield\n",
        &[],
    );
    let source = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("struct Device")
            && source.contains("create_device")
            && source.contains("name:"),
        "renamed declarations or uses missing"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_keeps_formatting_and_unrelated_comments_byte_for_byte() {
    let fixture = copy_fixture("mini");
    let path = fixture.path().join("src/lib.rs");
    write(
        &path,
        "// Keep this unrelated note.\nfn vieux() {  let x=1; }\n",
    );
    let before = fs::read(&path).expect("read before");
    let output = apply(fixture.path(), "vieux\told\tfn\n", &[]);
    let after = fs::read(&path).expect("read after");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(after).expect("UTF-8"),
        "// Keep this unrelated note.\nfn old() {  let x=1; }\n"
    );
    assert_ne!(before, fs::read(&path).expect("read final"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_inline_format_captures() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "fn f(equipement: u8, largeur: usize) { let _ = format!(\"{equipement} {equipement:?} {:largeur$}\", equipement, largeur=largeur); }\n",
    );
    let output = apply(
        fixture.path(),
        "equipement\tdevice\tlocal\nlargeur\twidth\tlocal\n",
        &[],
    );
    let source = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("{device}")
            && source.contains("{device:?}")
            && source.contains("{:width$}"),
        "format capture was not rewritten: {source}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_inside_macro_arguments() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "macro_rules! m { ($x:ident) => { $x }; } fn f() { let equipement = 1; assert_eq!(m!(equipement), 1); let _v = vec![equipement]; }\n",
    );
    let output = apply(fixture.path(), "equipement\tdevice\tlocal\n", &[]);
    let source = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("let device")
            && source.contains("m!(device)")
            && source.contains("vec![device]"),
        "macro tokens were not renamed: {source}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_backtick_and_intra_doc_references_in_comments() {
    let fixture = copy_fixture("mini");
    let path = fixture.path().join("src/lib.rs");
    write(
        &path,
        "/// See [`Equipement`] and `equipement::new`, not mon_equipement.\n#[doc = \"`Equipement`\"]\npub struct Equipement;\n",
    );
    let output = apply(
        fixture.path(),
        "Equipement\tDevice\tstruct\nequipement\tdevice\tmod\n",
        &[],
    );
    let source = fs::read_to_string(path).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("[`Device`]")
            && source.contains("`device::new`")
            && source.contains("mon_equipement"),
        "doc references not safely rewritten: {source}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_never_renames_external_idents() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "fn f() { let _x: Vec<u8> = Vec::new(); }\n",
    );
    let before = fs::read(fixture.path().join("src/lib.rs")).expect("read before");
    let output = apply(fixture.path(), "Vec\tVector\ttype\n", &[]);
    let after = fs::read(fixture.path().join("src/lib.rs")).expect("read after");
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(before, after, "external type was changed");
    assert!(
        text(&output.stderr).contains("Vec"),
        "external glossary entry should warn"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_renames_raw_identifiers() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "pub fn f() { let r#nom = 1; let _ = r#nom; }\n",
    );
    let output = apply(fixture.path(), "nom\tname\tlocal\n", &[]);
    let source = fs::read_to_string(fixture.path().join("src/lib.rs")).expect("read source");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        source.contains("r#name") && !source.contains("r#nom"),
        "raw identifier prefix was lost or name unchanged: {source}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_dry_run_writes_nothing() {
    let fixture = copy_fixture("mini");
    let path = fixture.path().join("src/lib.rs");
    let before = fs::read(&path).expect("read before");
    let output = apply(
        fixture.path(),
        "creer_equipement\tcreate_device\tfn\n",
        &["--dry-run"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        fs::read(path).expect("read after"),
        before,
        "dry run modified a file"
    );
    assert!(
        !text(&output.stdout).is_empty(),
        "dry run omitted its report"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_dry_run_writes_report_file_and_no_source() {
    let fixture = copy_fixture("mini");
    let path = fixture.path().join("src/lib.rs");
    let before = fs::read(&path).expect("read before");
    let report = fixture.path().join("report.tsv");
    let output = apply(
        fixture.path(),
        "creer_equipement\tcreate_device\tfn\n",
        &["--dry-run", "--report", "report.tsv"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(fs::read(path).expect("read after"), before);
    let written = fs::read_to_string(report).expect("report file written");
    assert!(!written.trim().is_empty(), "dry run report file is empty");
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_is_idempotent() {
    let fixture = copy_fixture("mini");
    let first = apply(fixture.path(), "creer_equipement\tcreate_device\tfn\n", &[]);
    let before = fs::read(fixture.path().join("src/lib.rs")).expect("read after first apply");
    let second = run(
        &[
            "apply",
            "--root",
            fixture.path().to_str().expect("root"),
            "--glossary",
            "glossary.tsv",
        ],
        fixture.path(),
    );
    assert_eq!(first.status.code(), Some(0));
    assert_eq!(second.status.code(), Some(0));
    assert_eq!(
        fs::read(fixture.path().join("src/lib.rs")).expect("read after second"),
        before
    );
    assert!(
        text(&second.stdout).is_empty(),
        "idempotent report should be empty"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_refuses_keyword_target_and_writes_nothing() {
    let fixture = copy_fixture("mini");
    let path = fixture.path().join("src/lib.rs");
    let before = fs::read(&path).expect("read before");
    let output = apply(fixture.path(), "creer_equipement\tmatch\tfn\n", &[]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        fs::read(path).expect("read after"),
        before,
        "invalid glossary changed source"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_warns_on_unused_glossary_key() {
    let fixture = copy_fixture("mini");
    let output = apply(fixture.path(), "absent_key\tmissing_key\tfn\n", &[]);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        text(&output.stderr).contains("absent_key"),
        "unused glossary key lacks warning"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_report_lists_every_change() {
    let fixture = copy_fixture("mini");
    let output = apply(
        fixture.path(),
        "creer_equipement\tcreate_device\tfn\nEquipement\tDevice\tstruct\n",
        &["--report", "report.tsv"],
    );
    let report = fs::read_to_string(fixture.path().join("report.tsv")).expect("read report");
    assert_eq!(output.status.code(), Some(0));
    assert!(
        report.contains("creer_equipement")
            && report.contains("create_device")
            && report.contains("Equipement")
            && report.contains("Device"),
        "report omits a changed identifier: {report}"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_exits_3_and_restores_everything_when_a_changed_file_does_not_parse() {
    let fixture = copy_fixture("mini");
    write(
        fixture.path().join("src/lib.rs"),
        "macro_rules! generated { () => { fn equipement( }; }\n",
    );
    let path = fixture.path().join("src/lib.rs");
    let before = fs::read(&path).expect("read original");
    let output = apply(fixture.path(), "equipement\tdevice\tfn\n", &[]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(
        fs::read(path).expect("read restored"),
        before,
        "failed apply was not atomic"
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nr_apply_skips_claude_git_target_and_hidden_directories() {
    let fixture = copy_fixture("mini");
    let broken = "fn f() { let loop = 1; creer_equipement(); }\n";
    let mut paths = Vec::new();
    for dir in [".claude/worktrees/x", ".git/x", "target/x", ".cache/x"] {
        let path = fixture.path().join(dir).join("a.rs");
        write(&path, broken);
        paths.push(path);
    }
    let output = apply(fixture.path(), "creer_equipement\tcreate_device\tfn\n", &[]);
    assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    for path in paths {
        assert_eq!(fs::read_to_string(path).expect("read"), broken);
    }
}
