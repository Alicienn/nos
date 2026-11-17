use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Vérifie que les changements sélectionnés ne touchent qu'aux commentaires.
pub fn run(args: &[String]) -> Result<i32, String> {
    let options = Options::parse(args)?;
    let (old_root, new_root, files, git_mode) =
        if let (Some(old), Some(new)) = (&options.old_dir, &options.new_dir) {
            let paths = files_under(old)?;
            let new_paths = files_under(new)?;
            let changed: BTreeSet<String> = paths.union(&new_paths).cloned().collect();
            (old.clone(), new.clone(), changed, false)
        } else {
            let repo = options.repo.clone().unwrap_or_else(|| PathBuf::from("."));
            let base = options
                .base
                .as_deref()
                .ok_or("check-comments-only requires <base> or --old-dir and --new-dir")?;
            let output = Command::new("git")
                .args(["diff", "--name-status", base, "--"])
                .current_dir(&repo)
                .output()
                .map_err(|e| format!("git diff failed: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "git diff failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            let mut changed = BTreeSet::new();
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                let mut fields = line.split('\t');
                let status = fields.next().unwrap_or("");
                let path = fields.next().unwrap_or("");
                changed.insert(path.to_owned());
                if status.starts_with('R')
                    && let Some(new) = fields.next()
                {
                    changed.insert(new.to_owned());
                }
            }
            (repo.clone(), repo, changed, true)
        };
    let mut findings = Vec::new();
    for path in files {
        if !matches_path(&path, &options.paths) {
            continue;
        }
        let old = if git_mode {
            git_file(&old_root, options.base.as_deref().unwrap_or("HEAD"), &path)?
        } else {
            read_optional(&old_root.join(&path))?
        };
        let new = read_optional(&new_root.join(&path))?;
        match (old, new) {
            (None, Some(_)) => {
                findings.push(vec![path, "added_file".into(), "0".into(), "0".into()])
            }
            (Some(_), None) => {
                findings.push(vec![path, "removed_file".into(), "0".into(), "0".into()])
            }
            (Some(old), Some(new)) => {
                if path.ends_with(".rs")
                    && (syn::parse_file(&old).is_err() || syn::parse_file(&new).is_err())
                {
                    eprintln!("{path}: Rust source could not be parsed");
                    return Ok(3);
                }
                if normalize(&path, &old)? != normalize(&path, &new)?
                    || (path.ends_with(".rs") && doctest_code(&old) != doctest_code(&new))
                {
                    findings.push(vec![
                        path.clone(),
                        "code_changed".into(),
                        "0".into(),
                        "0".into(),
                    ]);
                }
                if protected(&old) != protected(&new) {
                    findings.push(vec![
                        path.clone(),
                        "protected_marker_changed".into(),
                        "0".into(),
                        "0".into(),
                    ]);
                }
                let old_count = comment_lines(&path, &old);
                let new_count = comment_lines(&path, &new);
                if old_count >= 5
                    && ((new_count as f64) < (old_count as f64 * options.min_ratio)
                        || (new_count as f64) > (old_count as f64 * options.max_ratio))
                {
                    findings.push(vec![
                        path,
                        "comment_ratio".into(),
                        old_count.to_string(),
                        new_count.to_string(),
                    ]);
                }
            }
            (None, None) => {}
        }
    }
    findings.sort();
    print!("{}", crate::tsv::write(&findings));
    Ok(i32::from(!findings.is_empty()))
}

struct Options {
    base: Option<String>,
    repo: Option<PathBuf>,
    old_dir: Option<PathBuf>,
    new_dir: Option<PathBuf>,
    paths: Vec<String>,
    min_ratio: f64,
    max_ratio: f64,
}
impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut result = Self {
            base: None,
            repo: None,
            old_dir: None,
            new_dir: None,
            paths: Vec::new(),
            min_ratio: 0.9,
            max_ratio: 1.3,
        };
        let mut i = 0;
        while i < args.len() {
            let key = args[i].as_str();
            if key == "--path" {
                i += 1;
                result
                    .paths
                    .push(args.get(i).ok_or("--path requires a value")?.clone());
            } else if key == "--repo" {
                i += 1;
                result.repo = Some(PathBuf::from(args.get(i).ok_or("--repo requires a value")?));
            } else if key == "--old-dir" {
                i += 1;
                result.old_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--old-dir requires a value")?,
                ));
            } else if key == "--new-dir" {
                i += 1;
                result.new_dir = Some(PathBuf::from(
                    args.get(i).ok_or("--new-dir requires a value")?,
                ));
            } else if key == "--min-comment-ratio" {
                i += 1;
                result.min_ratio = args
                    .get(i)
                    .ok_or("--min-comment-ratio requires a value")?
                    .parse()
                    .map_err(|_| "invalid minimum ratio")?;
            } else if key == "--max-comment-ratio" {
                i += 1;
                result.max_ratio = args
                    .get(i)
                    .ok_or("--max-comment-ratio requires a value")?
                    .parse()
                    .map_err(|_| "invalid maximum ratio")?;
            } else if key.starts_with('-') {
                return Err(format!("unknown option: {key}"));
            } else if result.base.is_none() {
                result.base = Some(key.to_owned());
            } else {
                return Err(format!("unexpected argument: {key}"));
            }
            i += 1;
        }
        if result.old_dir.is_some() != result.new_dir.is_some() {
            return Err("--old-dir and --new-dir must be used together".into());
        }
        Ok(result)
    }
}

fn files_under(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut result = BTreeSet::new();
    for entry in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            result.insert(
                entry
                    .path()
                    .strip_prefix(root)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .replace('\\', "/"),
            );
        }
    }
    Ok(result)
}
fn read_optional(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}
fn git_file(repo: &Path, base: &str, path: &str) -> Result<Option<String>, String> {
    let spec = format!("{base}:{path}");
    let output = Command::new("git")
        .args(["show", &spec])
        .current_dir(repo)
        .output()
        .map_err(|e| format!("git show failed: {e}"))?;
    if !output.status.success() {
        return Ok(None);
    }
    String::from_utf8(output.stdout)
        .map(Some)
        .map_err(|e| format!("git content {spec} is not UTF-8: {e}"))
}
fn matches_path(path: &str, prefixes: &[String]) -> bool {
    prefixes.is_empty()
        || prefixes
            .iter()
            .any(|p| path == p || path.starts_with(&format!("{}/", p)))
}
fn normalize(path: &str, source: &str) -> Result<String, String> {
    if path.ends_with(".rs") {
        let cleaned = strip_doc_attrs(source);
        return cleaned
            .parse::<proc_macro2::TokenStream>()
            .map(|t| t.to_string())
            .map_err(|e| format!("Rust parse failed for {path}: {e}"));
    }
    let extension = Path::new(path)
        .extension()
        .and_then(|v| v.to_str())
        .unwrap_or("");
    if matches!(extension, "yaml" | "yml" | "toml" | "sh" | "py")
        || matches!(
            Path::new(path).file_name().and_then(|v| v.to_str()),
            Some("Makefile" | "Dockerfile")
        )
    {
        Ok(strip_hash_comments(source))
    } else if matches!(extension, "xml" | "tmpl") {
        Ok(strip_xml_comments(source))
    } else {
        Ok(source.to_owned())
    }
}
fn doctest_code(source: &str) -> Vec<String> {
    let mut inside = false;
    let mut code = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim_start().trim_start_matches('/').trim_start();
        let chars: Vec<char> = trimmed.chars().take(3).collect();
        if chars.len() == 3 && chars.iter().all(|c| *c == char::from(96)) {
            inside = !inside;
            continue;
        }
        if inside {
            let value = trimmed
                .strip_prefix("///")
                .or_else(|| trimmed.strip_prefix("//!"))
                .unwrap_or(trimmed)
                .trim_start();
            if value.trim_start().starts_with("//") {
                continue;
            }
            code.push(value.to_owned());
        }
    }
    code
}
fn strip_doc_attrs(source: &str) -> String {
    let source = source
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("///") && !trimmed.starts_with("//!")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut result = String::new();
    let mut rest = source.as_str();
    loop {
        let Some(start) = rest.find("#[doc") else {
            result.push_str(rest);
            break;
        };
        result.push_str(&rest[..start]);
        let Some(end) = rest[start..].find(']') else {
            result.push_str(&rest[start..]);
            break;
        };
        result.push_str("#[doc = \"\"]");
        rest = &rest[start + end + 1..];
    }
    result
}
fn strip_hash_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| {
            let mut quote = None;
            let mut escaped = false;
            let mut cut = line.len();
            for (i, ch) in line.char_indices() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if ch == '\\' {
                    escaped = true;
                    continue;
                }
                if let Some(q) = quote {
                    if ch == q {
                        quote = None;
                    }
                } else if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch == '#' && !(i == 0 && line.starts_with("#!")) {
                    cut = i;
                    break;
                }
            }
            format!("{}\n", &line[..cut])
        })
        .collect()
}
fn strip_xml_comments(source: &str) -> String {
    let mut result = String::new();
    let mut rest = source;
    loop {
        let Some(start) = rest.find("<!--") else {
            result.push_str(rest);
            break;
        };
        result.push_str(&rest[..start]);
        let Some(end) = rest[start + 4..].find("-->") else {
            break;
        };
        rest = &rest[start + 4 + end + 3..];
    }
    result
}
fn comment_lines(path: &str, source: &str) -> usize {
    if path.ends_with(".rs") {
        source
            .lines()
            .filter(|l| l.trim_start().starts_with("//") || l.contains("/*"))
            .count()
    } else if matches!(
        Path::new(path).extension().and_then(|v| v.to_str()),
        Some("xml" | "tmpl")
    ) {
        source.matches("<!--").count()
    } else {
        source
            .lines()
            .filter(|l| l.trim_start().starts_with('#'))
            .count()
    }
}
fn protected(source: &str) -> Vec<String> {
    let mut result = Vec::new();
    for field in source.split_whitespace() {
        let token = field.trim_matches(|c: char| {
            !c.is_alphanumeric() && !matches!(c, '-' | '_' | ':' | '.' | '/')
        });
        // Sentence or parenthesis punctuation after a marker is not part of it: French "WP105) :"
        // becomes English "WP105):", and the marker is still `WP105`.
        let token = if token.starts_with("http")
            || matches!(token, "exigence:" | "exigence-na:" | "SAFETY:")
        {
            token
        } else {
            token
                .split(|c: char| matches!(c, '`' | ')' | ']'))
                .next()
                .unwrap_or(token)
                .trim_end_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_' | '/'))
        };
        if token.starts_with("http://")
            || token.starts_with("https://")
            || token.starts_with("RFC")
            || token.starts_with("WP")
            || token.starts_with("BRIEF-")
            || token.starts_with("NSO-")
            || token == "exigence:"
            || token == "exigence-na:"
            || token == "SAFETY:"
        {
            result.push(token.to_owned());
        }
    }
    for key in ["exigence:", "exigence-na:", "SAFETY:"] {
        result.extend(source.match_indices(key).map(|_| key.to_owned()));
    }
    result.sort();
    result
}
