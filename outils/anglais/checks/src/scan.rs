use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Sélectionne les fichiers Rust des racines, avec le repli pour les mini-dépôts.
pub fn rust_files(root: &Path, includes: &[String]) -> Result<Vec<(PathBuf, String)>, String> {
    let defaults = [
        "crates",
        "fuzz",
        "tests",
        "profils",
        "bench",
        "banc",
        "deploiement",
        "demo",
    ];
    let selected: Vec<String> = if includes.is_empty() {
        let existing: Vec<String> = defaults
            .iter()
            .filter(|name| root.join(name).exists())
            .map(|name| (*name).to_owned())
            .collect();
        if existing.is_empty() {
            vec![".".to_owned()]
        } else {
            existing
        }
    } else {
        includes.to_vec()
    };
    let mut files = Vec::new();
    for include in selected {
        let base = root.join(&include);
        if !base.exists() {
            continue;
        }
        for entry in WalkDir::new(&base).into_iter().filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            !matches!(
                name.as_ref(),
                ".git" | "target" | "outils" | "agentwork" | "connaissances"
            )
        }) {
            let entry =
                entry.map_err(|error| format!("cannot walk {}: {error}", base.display()))?;
            if entry.file_type().is_file()
                && entry.path().extension().is_some_and(|ext| ext == "rs")
            {
                let relative = entry
                    .path()
                    .strip_prefix(root)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                files.push((entry.path().to_path_buf(), relative));
            }
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    files.dedup_by(|a, b| a.0 == b.0);
    Ok(files)
}
