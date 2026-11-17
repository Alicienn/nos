use crate::{extract, tsv};
use proc_macro2::{TokenStream, TokenTree};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use walkdir::WalkDir;

const CLOSED: &str = "les des une est sont pas avec pour sans dans sur que qui cette ces aux mais donc dont très aussi comme être avoir fait doit peut tout plus bonjour equipement";

/// Signale les mots français dans les portées demandées.
pub fn run(
    root: &Path,
    lexicon: Option<&Path>,
    exceptions: Option<&Path>,
    scopes: &str,
    excludes: &[String],
    includes: &[String],
    output_path: Option<&Path>,
    format: &str,
) -> Result<i32, String> {
    let mut dictionary = BTreeMap::new();
    if let Some(path) = lexicon {
        for row in tsv::read(path, 3)? {
            if row.cells[2] != "same" && row.cells[0] != row.cells[1] {
                dictionary.insert(normalize(&row.cells[0]), row.cells[1].clone());
            }
        }
    }
    let mut exception_set = BTreeSet::new();
    if let Some(path) = exceptions {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        for (i, line) in content.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((pattern, word)) = line.split_once(':') else {
                return Err(format!("{}:{}: malformed exception", path.display(), i + 1));
            };
            exception_set.insert((pattern.to_owned(), normalize(word.trim())));
        }
    }
    let scopes: BTreeSet<&str> = scopes.split(',').filter(|s| !s.is_empty()).collect();
    let mut output = Vec::new();
    let mut files = Vec::new();
    for entry in WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| {
            let n = e.file_name().to_string_lossy();
            !matches!(
                n.as_ref(),
                ".git" | "target" | "outils" | "agentwork" | "connaissances"
            )
        })
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            if excludes.iter().any(|p| extract::path_matches(p, &rel)) {
                continue;
            }
            if !includes.is_empty() && !includes.iter().any(|p| extract::path_matches(p, &rel)) {
                continue;
            }
            files.push((entry.path().to_path_buf(), rel));
        }
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));
    for (path, rel) in &files {
        if scopes.contains("paths") {
            let name = Path::new(rel)
                .file_name()
                .unwrap_or_default()
                .to_string_lossy();
            for token in words(&name) {
                report(
                    &mut output,
                    &dictionary,
                    &exception_set,
                    (rel, "paths"),
                    &token,
                    &name,
                    1,
                );
            }
        }
        let source = match std::fs::read_to_string(path) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if rel.ends_with(".rs") {
            if scopes.contains("idents")
                && let Ok(tokens) = source.parse::<TokenStream>()
            {
                walk_idents(tokens, |ident, span| {
                    let pos = span.start();
                    let ctx = source.lines().nth(pos.line.saturating_sub(1)).unwrap_or("");
                    report(
                        &mut output,
                        &dictionary,
                        &exception_set,
                        (rel, "idents"),
                        &ident.to_string(),
                        ctx,
                        pos.line,
                    );
                });
            }
            if scopes.contains("strings") || scopes.contains("comments") {
                if let Ok(tokens) = source.parse::<TokenStream>() {
                    walk_literals(tokens, |value, line| {
                        if scopes.contains("strings") {
                            report_words(
                                &mut output,
                                &dictionary,
                                &exception_set,
                                (rel, "strings"),
                                &value,
                                line,
                            );
                        }
                    });
                }
                if scopes.contains("comments") {
                    for (line_num, line) in source.lines().enumerate() {
                        for text in rust_comments(line) {
                            report_words(
                                &mut output,
                                &dictionary,
                                &exception_set,
                                (rel, "comments"),
                                &text,
                                line_num + 1,
                            );
                        }
                    }
                }
            }
        } else {
            if scopes.contains("comments") {
                for (n, line) in source.lines().enumerate() {
                    let trim = line.trim_start();
                    if trim.starts_with('#') {
                        let comment = trim.strip_prefix('#').unwrap_or(trim);
                        report_words(
                            &mut output,
                            &dictionary,
                            &exception_set,
                            (rel, "comments"),
                            comment,
                            n + 1,
                        );
                    }
                    let mut rest = line;
                    while let Some(start) = rest.find("<!--") {
                        rest = &rest[start + 4..];
                        let end = rest.find("-->").unwrap_or(rest.len());
                        report_words(
                            &mut output,
                            &dictionary,
                            &exception_set,
                            (rel, "comments"),
                            &rest[..end],
                            n + 1,
                        );
                        if end == rest.len() {
                            break;
                        }
                        rest = &rest[end + 3..];
                    }
                }
            }
            if scopes.contains("text") {
                for (n, line) in source.lines().enumerate() {
                    report_words(
                        &mut output,
                        &dictionary,
                        &exception_set,
                        (rel, "text"),
                        line,
                        n + 1,
                    );
                }
            }
        }
    }
    output.sort();
    output.dedup();
    tsv::emit(
        &output,
        &["location", "scope", "word", "suggestion", "context"],
        format,
        output_path,
    )?;
    Ok(i32::from(!output.is_empty()))
}

fn normalize(value: &str) -> String {
    value
        .chars()
        .flat_map(|c| c.to_lowercase())
        .map(|c| match c {
            'à' | 'â' | 'ä' => 'a',
            'ç' => 'c',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ÿ' => 'y',
            'œ' => 'o',
            'æ' => 'a',
            _ => c,
        })
        .collect()
}
fn words(value: &str) -> Vec<String> {
    value
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}
fn report_words(
    out: &mut Vec<Vec<String>>,
    dict: &BTreeMap<String, String>,
    exceptions: &BTreeSet<(String, String)>,
    path_scope: (&str, &str),
    context: &str,
    line: usize,
) {
    for word in words(context) {
        report(out, dict, exceptions, path_scope, &word, context, line);
    }
}
fn report(
    out: &mut Vec<Vec<String>>,
    dict: &BTreeMap<String, String>,
    exceptions: &BTreeSet<(String, String)>,
    path_scope: (&str, &str),
    word: &str,
    context: &str,
    line: usize,
) {
    let (path, scope) = path_scope;
    let key = normalize(word);
    if context.contains("http://")
        || context.contains("https://")
        || context.trim_start().starts_with("// exigence:")
        || context.trim_start().starts_with("// exigence-na:")
    {
        return;
    }
    if exceptions
        .iter()
        .any(|(pattern, w)| (w == &key || w == "*") && (pattern == "*" || extract::path_matches(pattern, path)))
    {
        return;
    }
    let closed = CLOSED
        .split_whitespace()
        .any(|known| normalize(known) == key);
    let accented = word
        .chars()
        .any(|c| "àâäçéèêëîïôöùûüÿœæÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸŒÆ".contains(c));
    let suggestion = dict.get(&key).cloned().unwrap_or_default();
    if dict.contains_key(&key) || closed || accented {
        let context: String = context.chars().take(80).collect();
        let location = format!("{path}:{line}:1");
        out.push(vec![
            location,
            scope.to_owned(),
            word.to_owned(),
            suggestion,
            context,
        ]);
    }
}
fn walk_idents(stream: TokenStream, mut f: impl FnMut(proc_macro2::Ident, proc_macro2::Span)) {
    fn visit(stream: TokenStream, f: &mut impl FnMut(proc_macro2::Ident, proc_macro2::Span)) {
        for t in stream {
            match t {
                TokenTree::Ident(id) => {
                    let s = id.span();
                    f(id, s)
                }
                TokenTree::Group(g) => visit(g.stream(), f),
                _ => {}
            }
        }
    }
    visit(stream, &mut f)
}
fn walk_literals(stream: TokenStream, mut f: impl FnMut(String, usize)) {
    fn visit(stream: TokenStream, f: &mut impl FnMut(String, usize)) {
        for t in stream {
            match t {
                TokenTree::Literal(l) => {
                    if let Some(v) = crate::literals::decode(&l) {
                        f(v, l.span().start().line)
                    }
                }
                TokenTree::Group(g) => visit(g.stream(), f),
                _ => {}
            }
        }
    }
    visit(stream, &mut f)
}
fn rust_comments(line: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if quote.is_some() && ch == '\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            result.push(line[i + 2..].to_owned());
            break;
        }
        if i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && let Some(end) = line[i + 2..].find("*/")
        {
            result.push(line[i + 2..i + 2 + end].to_owned());
            i += end + 4;
            continue;
        }
        i += 1;
    }
    result
}
