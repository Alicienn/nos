use crate::{literals, scan, tsv};
use proc_macro2::{TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Extrait les chaînes Rust et les valeurs de chaînes YAML ou JSON sélectionnées.
pub fn run(
    root: &Path,
    includes: &[String],
    preset: Option<&Path>,
    data: &[String],
    output_path: Option<&Path>,
    format: &str,
) -> Result<i32, String> {
    let mut values: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (path, relative) in scan::rust_files(root, includes)? {
        let source = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        let tokens = source
            .parse::<TokenStream>()
            .map_err(|error| format!("{}: {error}", path.display()))?;
        collect_stream(&tokens, &relative, &source, false, &mut values);
    }
    for pattern in data {
        for (path, relative) in matched_files(root, pattern)? {
            let source = std::fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            collect_data(&source, &relative, &mut values);
        }
    }
    let presets = if let Some(path) = preset {
        let mut map = BTreeMap::new();
        for row in tsv::read(path, 4)? {
            map.insert(row.cells[1].clone(), row.cells[2].clone());
        }
        map
    } else {
        BTreeMap::new()
    };
    let mut output = Vec::new();
    for (text, (flags, locations)) in values {
        let mut flags = flags;
        let translation = if let Some(value) = presets.get(&text) {
            flags.insert("preset".to_owned());
            value.clone()
        } else {
            String::new()
        };
        output.push(vec![
            text,
            translation,
            flags.into_iter().collect::<Vec<_>>().join(","),
            locations.into_iter().collect::<Vec<_>>().join(" "),
        ]);
    }
    tsv::emit(
        &output,
        &["text", "translation", "flags", "locations"],
        format,
        output_path,
    )?;
    Ok(0)
}

fn collect_stream(
    tokens: &TokenStream,
    file: &str,
    source: &str,
    test: bool,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    let trees: Vec<_> = tokens.clone().into_iter().collect();
    let file_is_test = test
        || file.split('/').any(|part| part == "tests")
        || source.contains("#[test]")
        || source.contains("#[cfg(test)]");
    let mut i = 0;
    while i < trees.len() {
        if let (
            Some(TokenTree::Ident(name)),
            Some(TokenTree::Punct(bang)),
            Some(TokenTree::Group(group)),
        ) = (trees.get(i), trees.get(i + 1), trees.get(i + 2))
            && bang.as_char() == '!'
        {
            let name = name.to_string();
            add_stream_literals(&group.stream(), file, source, Some(name), file_is_test, out);
            i += 3;
            continue;
        }
        if let TokenTree::Group(group) = &trees[i] {
            collect_stream(&group.stream(), file, source, file_is_test, out);
        }
        i += 1;
    }
    add_direct_literals(tokens, file, source, file_is_test, out);
}

fn add_direct_literals(
    tokens: &TokenStream,
    file: &str,
    source: &str,
    test: bool,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    let mut found = Vec::new();
    literals::visit_literals(tokens.clone(), &mut |literal| found.push(literal));
    for literal in found {
        let Some(value) = literals::decode(&literal) else {
            continue;
        };
        let span = literal.span().start();
        if source_line_context(source, span.line, span.column) {
            continue;
        }
        add_value(value, literal, file, source, None, test, out);
    }
}

fn add_stream_literals(
    tokens: &TokenStream,
    file: &str,
    source: &str,
    macro_name: Option<String>,
    test: bool,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    let mut literals_found = Vec::new();
    literals::visit_literals(tokens.clone(), &mut |literal| literals_found.push(literal));
    for literal in literals_found {
        let Some(value) = literals::decode(&literal) else {
            continue;
        };
        if !value.chars().any(char::is_alphabetic) {
            continue;
        }
        let raw = literal.to_string();
        if raw.starts_with("b\"") || raw.starts_with("br") || raw.starts_with("c\"") {
            continue;
        }
        add_value(
            value,
            literal,
            file,
            source,
            macro_name.as_deref(),
            test,
            out,
        );
    }
}

fn add_value(
    value: String,
    literal: proc_macro2::Literal,
    file: &str,
    source: &str,
    macro_name: Option<&str>,
    test: bool,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    if !value.chars().any(char::is_alphabetic) {
        return;
    }
    let span = literal.span().start();
    let line_text = source
        .lines()
        .nth(span.line.saturating_sub(1))
        .unwrap_or("");
    if source_line_context(source, span.line, span.column) {
        return;
    }
    let mut flags = BTreeSet::new();
    if test || file.split('/').any(|part| part == "tests") {
        flags.insert("test".into());
    }
    if let Some(name) = macro_name {
        if matches!(
            name,
            "format"
                | "format_args"
                | "println"
                | "print"
                | "eprintln"
                | "eprint"
                | "write"
                | "writeln"
                | "panic"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
        ) {
            flags.insert("format".into());
        }
        if matches!(name, "info" | "debug" | "warn" | "error" | "trace" | "span") {
            flags.insert("log".into());
        }
    }
    if line_text.contains("#[serde") {
        flags.insert("serde-attr".into());
    }
    if Path::new(&value).exists() {
        flags.insert("path-like".into());
    }
    if value.split_whitespace().count() == 1
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.:/-".contains(c))
    {
        flags.insert("ident-like".into());
    }
    let location = format!("{file}:{}:{}", span.line, span.column + 1);
    let entry = out.entry(value).or_default();
    entry.0.extend(flags);
    entry.1.insert(location);
}

fn source_line_context(source: &str, line_number: usize, column: usize) -> bool {
    let Some(line) = source.lines().nth(line_number.saturating_sub(1)) else {
        return false;
    };
    let before = line.get(..column.min(line.len())).unwrap_or("");
    if let Some(start) = before.rfind("#[") {
        let content = &before[start..];
        if !content.contains(']') {
            return content.contains("doc")
                || content.contains("cfg")
                || content.contains("path")
                || content.contains("link");
        }
    }
    let macro_prefix = before
        .rfind('!')
        .map(|index| &before[..index])
        .unwrap_or(before);
    let macro_name = macro_prefix
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
        .next()
        .unwrap_or("");
    [
        "include_str",
        "include_bytes",
        "env",
        "option_env",
        "concat",
        "extern",
    ]
    .contains(&macro_name)
}

fn collect_data(
    source: &str,
    file: &str,
    out: &mut BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
) {
    for (index, line) in source.lines().enumerate() {
        let value = if line.trim_start().starts_with('{') {
            json_values(line)
        } else {
            yaml_value(line)
        };
        for value in value {
            if value.chars().any(char::is_alphabetic) {
                let mut extracted = vec![value.clone()];
                let words: Vec<&str> = value.split_whitespace().collect();
                if words.len() > 1 {
                    for width in 1..words.len() {
                        for start in 0..=words.len() - width {
                            extracted.push(words[start..start + width].join(" "));
                        }
                    }
                }
                for item in extracted {
                    let entry = out.entry(item).or_default();
                    entry.0.insert("data".into());
                    entry.1.insert(format!("{file}:{}", index + 1));
                }
            }
        }
    }
}

fn json_values(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut current = String::new();
    let mut after_colon = false;
    for ch in line.chars() {
        if in_string {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                if after_colon {
                    result.push(current.clone());
                }
                current.clear();
                in_string = false;
                after_colon = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_string = true;
            current.clear();
        } else if ch == ':' {
            after_colon = true;
        } else if !ch.is_whitespace() && ch != ',' && ch != '{' && ch != '}' {
            after_colon = false;
        }
    }
    result
}

fn yaml_value(line: &str) -> Vec<String> {
    line.split_once(':')
        .map(|(_, value)| {
            let value = value.trim().trim_matches('"').trim_matches('\'');
            if value.is_empty() || value.starts_with('#') {
                Vec::new()
            } else {
                vec![value.to_owned()]
            }
        })
        .unwrap_or_default()
}

fn matched_files(root: &Path, pattern: &str) -> Result<Vec<(std::path::PathBuf, String)>, String> {
    let mut result = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if simple_match(pattern, &relative) {
            result.push((entry.path().to_path_buf(), relative));
        }
    }
    result.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(result)
}

fn simple_match(pattern: &str, value: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        value.ends_with(suffix)
    } else {
        value == pattern || value.starts_with(&format!("{}/", pattern))
    }
}

/// Vérifie si un chemin correspond à un motif simple de type shell.
pub fn path_matches(pattern: &str, value: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        value == prefix || value.starts_with(&format!("{prefix}/"))
    } else if let Some(suffix) = pattern.strip_prefix("**/") {
        simple_match(suffix, value)
            || value
                .match_indices('/')
                .any(|(i, _)| simple_match(suffix, &value[i + 1..]))
    } else {
        simple_match(pattern, value)
    }
}
