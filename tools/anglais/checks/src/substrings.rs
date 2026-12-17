use crate::tsv;
use std::path::Path;

/// Repère les fragments de test ou de données absents des messages englobants.
pub fn run(path: &Path, min_len: usize) -> Result<i32, String> {
    let rows = tsv::read(path, 4)?;
    let messages: Vec<_> = rows
        .iter()
        .filter(|row| !flags(&row.cells[2]) && !row.cells[1].is_empty())
        .collect();
    let mut output = Vec::new();
    for fragment in &rows {
        if !flags(&fragment.cells[2])
            || fragment.cells[1].is_empty()
            || fragment.cells[0].chars().count() < min_len
        {
            continue;
        }
        for message in &messages {
            if message.cells[0].contains(&fragment.cells[0])
                && !message.cells[1].contains(&fragment.cells[1])
            {
                output.push(vec![
                    fragment.cells[0].clone(),
                    fragment.cells[1].clone(),
                    message.cells[0].clone(),
                    message.cells[1].clone(),
                ]);
            }
        }
    }
    output.sort();
    print!("{}", tsv::write(&output));
    Ok(i32::from(!output.is_empty()))
}

fn flags(value: &str) -> bool {
    value
        .split(',')
        .any(|flag| flag == "test" || flag == "data")
}
