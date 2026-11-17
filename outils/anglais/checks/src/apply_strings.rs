use crate::{check_table, literals, tsv};
use proc_macro2::TokenStream;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Applique les traductions validées aux fichiers indiqués par les emplacements.
pub fn run(table: &Path, root: &Path, dry_run: bool, require_all: bool) -> Result<i32, String> {
    if check_table::run_quiet(table)? != 0 {
        return Ok(1);
    }
    let rows = tsv::read(table, 4)?;
    let mut edits: BTreeMap<PathBuf, Vec<(usize, usize, String, String)>> = BTreeMap::new();
    let mut missing = false;
    for row in rows {
        let text = &row.cells[0];
        let translation = &row.cells[1];
        if translation.is_empty() {
            eprintln!("{}: empty translation ignored", row.line);
            missing = true;
            continue;
        }
        for location in row.cells[3].split_whitespace() {
            let mut parts = location.rsplitn(3, ':');
            let last = parts
                .next()
                .ok_or_else(|| format!("invalid location: {location}"))?;
            let next = parts
                .next()
                .ok_or_else(|| format!("invalid location: {location}"))?;
            let (line, column, file) = if let (Ok(column), Ok(line), Some(file)) =
                (last.parse::<usize>(), next.parse::<usize>(), parts.next())
            {
                (line, Some(column), file)
            } else {
                let line = last
                    .parse::<usize>()
                    .map_err(|_| format!("invalid location: {location}"))?;
                (line, None, next)
            };
            let path = root.join(file);
            let source = std::fs::read_to_string(&path)
                .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
            let mut spans = Vec::new();
            if path.extension().is_some_and(|ext| ext == "rs") {
                let tokens = source
                    .parse::<TokenStream>()
                    .map_err(|error| format!("{}: {error}", path.display()))?;
                literals::visit_literals(tokens, &mut |literal| {
                    let span = literal.span();
                    let start = span.start();
                    let end = span.end();
                    if start.line == line
                        && Some(start.column + 1) == column
                        && literals::decode(&literal).as_deref() == Some(text.as_str())
                    {
                        spans.push((
                            line_col_offset(&source, start.line, start.column),
                            line_col_offset(&source, end.line, end.column),
                            literal.to_string(),
                        ));
                    }
                });
            }
            if let Some((start, end, original)) = spans.first() {
                edits.entry(path.clone()).or_default().push((
                    *start,
                    *end,
                    original.clone(),
                    translated_literal(original, translation),
                ));
            } else if let Some((start, end)) = find_data_value(&source, line, text) {
                edits.entry(path.clone()).or_default().push((
                    start,
                    end,
                    text.clone(),
                    translation.clone(),
                ));
            } else {
                return Ok(1);
            }
        }
    }
    if require_all && missing {
        return Ok(1);
    }
    let mut updates = Vec::new();
    for (path, mut changes) in edits {
        let original = std::fs::read_to_string(&path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        changes.sort_by_key(|item| std::cmp::Reverse(item.0));
        let mut updated = original.clone();
        let mut previous = updated.len();
        for (start, end, _, replacement) in changes {
            if end > previous || end > updated.len() {
                return Ok(1);
            }
            updated.replace_range(start..end, &replacement);
            previous = start;
        }
        updates.push((path, updated));
    }
    if !dry_run {
        for (path, contents) in updates {
            std::fs::write(&path, contents)
                .map_err(|error| format!("cannot write {}: {error}", path.display()))?;
        }
    }
    Ok(0)
}

/// Byte offset of a `(line, column)` position. The column counts characters (as `proc-macro2` spans do),
/// not bytes: a line with accented letters before the literal would otherwise cut a character in two.
fn line_col_offset(source: &str, line: usize, column: usize) -> usize {
    let mut lines = source.split_inclusive('\n');
    let before = lines
        .by_ref()
        .take(line.saturating_sub(1))
        .map(str::len)
        .sum::<usize>();
    let in_line = lines
        .next()
        .map(|text| {
            text.char_indices()
                .nth(column)
                .map_or(text.len(), |(index, _)| index)
        })
        .unwrap_or(0);
    before + in_line
}

fn translated_literal(original: &str, value: &str) -> String {
    if original.starts_with('r') {
        let hashes = original.chars().skip(1).take_while(|c| *c == '#').count();
        let internal = value
            .chars()
            .collect::<Vec<_>>()
            .windows(2)
            .filter(|pair| pair[0] == '\"')
            .map(|pair| pair[1])
            .filter(|c| *c == '#')
            .count();
        let mut count = if value.contains('\"') {
            hashes.max(internal + 1).max(2)
        } else {
            hashes
        };
        loop {
            let close = format!("\"{}", "#".repeat(count));
            if !value.contains(&close) {
                return format!("r{}\"{}\"{}", "#".repeat(count), value, "#".repeat(count));
            }
            count += 1;
        }
    }
    literals::encode(value)
}

fn find_data_value(source: &str, line: usize, text: &str) -> Option<(usize, usize)> {
    let start = line_col_offset(source, line, 0);
    let segment = source[start..].split('\n').next()?;
    let first = segment.find(text)?;
    if segment[first + text.len()..].contains(text) {
        return None;
    }
    let left = first;
    let right = first + text.len();
    let prefix = &segment[..left];
    let (a, b) = if let Some(q) = prefix.rfind('"') {
        let close = segment[right..].find('"')? + right;
        (q, close + 1)
    } else if let Some(q) = prefix.rfind('\'') {
        let close = segment[right..].find('\'')? + right;
        (q, close + 1)
    } else {
        (left, right)
    };
    Some((start + a, start + b))
}
