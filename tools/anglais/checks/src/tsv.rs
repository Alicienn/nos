use std::path::Path;

/// Une ligne décodée d'une table séparée par des tabulations.
#[derive(Clone, Debug)]
pub struct Row {
    /// Numéro de ligne source, à partir de un.
    pub line: usize,
    /// Colonnes décodées.
    pub cells: Vec<String>,
}

/// Lit les cellules TSV échappées et situe les erreurs dans le fichier source.
pub fn read(path: &Path, columns: usize) -> Result<Vec<Row>, String> {
    let source = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
    parse(&source, columns, &path.display().to_string())
}

/// Analyse des cellules TSV échappées dans un texte.
pub fn parse(source: &str, columns: usize, name: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cells = line
            .split('\t')
            .map(decode)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|reason| format!("{name}:{}: {reason}", index + 1))?;
        if cells.len() != columns {
            return Err(format!(
                "{name}:{}: expected {columns} columns, found {}",
                index + 1,
                cells.len()
            ));
        }
        rows.push(Row {
            line: index + 1,
            cells,
        });
    }
    Ok(rows)
}

fn decode(cell: &str) -> Result<String, String> {
    let mut result = String::new();
    let mut chars = cell.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            result.push(ch);
            continue;
        }
        match chars.next() {
            Some('t') => result.push('\t'),
            Some('n') => result.push('\n'),
            Some('\\') => result.push('\\'),
            Some('"') => result.push('"'),
            Some(other) => return Err(format!("unsupported escape \\{other}")),
            None => return Err("trailing escape".to_owned()),
        }
    }
    Ok(result)
}

/// Encode une cellule TSV.
pub fn encode(cell: &str) -> String {
    cell.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

/// Écrit des lignes au format TSV échappé du contrat.
pub fn write(rows: &[Vec<String>]) -> String {
    let mut output = String::new();
    for row in rows {
        output.push_str(
            &row.iter()
                .map(|cell| encode(cell))
                .collect::<Vec<_>>()
                .join("\t"),
        );
        output.push('\n');
    }
    output
}

/// Écrit des lignes TSV ou JSON sur la sortie choisie.
pub fn emit(
    rows: &[Vec<String>],
    columns: &[&str],
    format: &str,
    output: Option<&Path>,
) -> Result<(), String> {
    let contents = if format == "json" {
        let objects: Vec<serde_json::Map<String, serde_json::Value>> = rows
            .iter()
            .map(|row| {
                columns
                    .iter()
                    .zip(row)
                    .map(|(key, value)| {
                        ((*key).to_owned(), serde_json::Value::String(value.clone()))
                    })
                    .collect()
            })
            .collect();
        serde_json::to_string_pretty(&objects)
            .map_err(|error| format!("cannot encode JSON output: {error}"))?
            + "\n"
    } else {
        write(rows)
    };
    if let Some(path) = output {
        std::fs::write(path, contents)
            .map_err(|error| format!("cannot write {}: {error}", path.display()))
    } else {
        print!("{contents}");
        Ok(())
    }
}
