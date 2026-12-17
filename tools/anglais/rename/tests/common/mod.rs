use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

pub fn copy_fixture(name: &str) -> TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    let target = tempfile::tempdir().expect("create fixture directory");
    copy_tree(&source, target.path());
    target
}

fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).expect("create copied directory");
    for entry in fs::read_dir(source).expect("read fixture directory") {
        let entry = entry.expect("read fixture entry");
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().replace(".fixture", "");
        let destination = target.join(name);
        if path.is_dir() {
            copy_tree(&path, &destination);
        } else {
            fs::copy(path, destination).expect("copy fixture file");
        }
    }
}

pub fn run(args: &[&str], dir: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nos-rename"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run nos-rename")
}

pub fn write(path: impl AsRef<Path>, contents: &str) {
    let path = path.as_ref();
    fs::create_dir_all(path.parent().expect("file parent")).expect("create parent");
    fs::write(path, contents).expect("write test input");
}

pub fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).expect("UTF-8 output")
}
