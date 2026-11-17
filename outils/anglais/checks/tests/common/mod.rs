use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

pub fn project() -> TempDir {
    tempfile::tempdir().unwrap()
}

pub fn write_file(root: &Path, name: &str, contents: &str) -> PathBuf {
    let path = root.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, contents).unwrap();
    path
}

pub fn run(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nos-english-check"))
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap()
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

pub fn rows(output: &Output) -> Vec<Vec<String>> {
    stdout(output)
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect()
}

pub fn extracted_row(root: &Path, text: &str, translation: &str, options: &[&str]) -> String {
    let mut args = vec!["extract-strings"];
    args.extend_from_slice(options);
    let output = run(&args, root);
    let mut row = rows(&output)
        .into_iter()
        .find(|columns| columns.first().is_some_and(|value| value == text))
        .unwrap();
    row[1] = translation.to_owned();
    row.join("\t")
}

pub fn table(root: &Path, body: &str) -> PathBuf {
    write_file(root, "strings.tsv", body)
}

pub fn copy_fixture(name: &str) -> TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    let target = tempfile::tempdir().unwrap();
    copy_fixture_tree(&source, target.path());
    target
}

fn copy_fixture_tree(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let source_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let target_name = name.strip_suffix(".fixture").unwrap_or(&name);
        let target_path = target.join(target_name);
        if source_path.is_dir() {
            fs::create_dir_all(&target_path).unwrap();
            copy_fixture_tree(&source_path, &target_path);
        } else {
            fs::copy(source_path, target_path).unwrap();
        }
    }
}
