use crate::tsv;
use std::path::Path;

/// Vérifie les traductions selon les cinq règles de conservation du format.
pub fn run(path: &Path) -> Result<i32, String> {
    let code = run_quiet(path)?;
    let rows = tsv::read(path, 4)?;
    let mut output = Vec::new();
    for row in rows {
        let text = &row.cells[0];
        let translation = &row.cells[1];
        if translation.is_empty() {
            continue;
        }
        for rule in violations(text, translation) {
            output.push(vec![
                row.line.to_string(),
                rule,
                text.clone(),
                translation.clone(),
            ]);
        }
    }
    print!("{}", tsv::write(&output));
    Ok(code)
}

/// Vérifie une table sans écrire les constats sur la sortie standard.
pub fn run_quiet(path: &Path) -> Result<i32, String> {
    let rows = tsv::read(path, 4)?;
    let mut found = false;
    for row in rows {
        let [text, translation, _, _] = row.cells.as_slice() else {
            continue;
        };
        if translation.is_empty() {
            continue;
        }
        found |= !violations(text, translation).is_empty();
    }
    Ok(i32::from(found))
}

fn violations(text: &str, translation: &str) -> Vec<String> {
    let mut rules = Vec::new();
    if markers(text) != markers(translation) {
        rules.push("R1".to_owned());
    }
    if text.matches('\n').count() != translation.matches('\n').count() {
        rules.push("R2".to_owned());
    }
    if edges(text) != edges(translation) {
        rules.push("R3".to_owned());
    }
    if protected(text)
        .iter()
        .any(|part| !translation.contains(part))
    {
        rules.push("R4".to_owned());
    }
    if translation.contains('\t') || translation.contains('\r') {
        rules.push("R5".to_owned());
    }
    rules
}

fn edges(value: &str) -> (&str, &str) {
    let start = value.len() - value.trim_start_matches(char::is_whitespace).len();
    let end = value.trim_end_matches(char::is_whitespace).len();
    (&value[..start], &value[end..])
}

fn markers(value: &str) -> Vec<String> {
    let mut found = Vec::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    let mut implicit = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'{' {
                found.push("{{".into());
                i += 2;
                continue;
            }
            if let Some(offset) = value[i + 1..].find('}') {
                let inside = &value[i + 1..i + 1 + offset];
                if !inside.contains('{') {
                    if inside.is_empty() {
                        found.push(format!("{{}}#{implicit}"));
                        implicit += 1;
                    } else {
                        found.push(format!("{{{inside}}}"));
                    }
                    i += offset + 2;
                    continue;
                }
            }
        } else if bytes[i] == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            found.push("}}".into());
            i += 2;
            continue;
        }
        i += 1;
    }
    found.sort();
    found
}

fn protected(value: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut rest = value;
    while let Some(start) = rest.find('\u{60}') {
        rest = &rest[start + 1..];
        if let Some(end) = rest.find('\u{60}') {
            result.push(format!("{}{}{}", '\u{60}', &rest[..end], '\u{60}'));
            rest = &rest[end + 1..];
        } else {
            break;
        }
    }
    let chars: Vec<char> = value.chars().collect();
    for i in 0..chars.len() {
        if chars[i] == '-' && chars.get(i + 1) == Some(&'-') {
            let end = (i + 2..chars.len())
                .find(|j| !chars[*j].is_alphanumeric() && chars[*j] != '-' && chars[*j] != '_')
                .unwrap_or(chars.len());
            if end > i + 2 {
                result.push(chars[i..end].iter().collect());
            }
        }
        if chars[i] == '<'
            && let Some(end) = (i + 1..chars.len()).find(|j| chars[*j] == '>')
        {
            result.push(chars[i..=end].iter().collect());
        }
    }
    result.sort();
    result.dedup();
    result
}
