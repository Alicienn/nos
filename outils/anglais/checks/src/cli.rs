use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Distribue les arguments de commande et renvoie le code de sortie.
pub fn run(args: Vec<String>) -> Result<i32, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Err(usage().into());
    };
    let options = &args[1..];
    match command {
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(0)
        }
        "extract-strings" => extract(options),
        "apply-strings" => apply(options),
        "check-table" => {
            let path = required_path(options, "--table")?;
            crate::check_table::run(&path)
        }
        "check-substrings" => substrings(options),
        "check-comments-only" => crate::comments_only::run(options),
        "detect-french" => detect(options),
        other => Err(format!("unknown subcommand: {other}\n{}", usage())),
    }
}
fn usage() -> &'static str {
    "nos-english-check <extract-strings|apply-strings|check-table|check-substrings|check-comments-only|detect-french> [options]"
}
fn value(args: &[String], key: &str) -> Result<Option<String>, String> {
    let mut found = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            i += 1;
            found = Some(
                args.get(i)
                    .ok_or_else(|| format!("{key} requires a value"))?
                    .clone(),
            );
        }
        i += 1;
    }
    Ok(found)
}
fn repeated(args: &[String], key: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == key {
            i += 1;
            out.push(
                args.get(i)
                    .ok_or_else(|| format!("{key} requires a value"))?
                    .clone(),
            );
        }
        i += 1;
    }
    Ok(out)
}
fn root(args: &[String]) -> Result<PathBuf, String> {
    Ok(PathBuf::from(
        value(args, "--root")?.unwrap_or_else(|| ".".into()),
    ))
}
fn required_path(args: &[String], key: &str) -> Result<PathBuf, String> {
    value(args, key)?
        .map(PathBuf::from)
        .ok_or_else(|| format!("{key} is required"))
}
fn extract(args: &[String]) -> Result<i32, String> {
    reject_unknown(
        args,
        &[
            "--root",
            "--include",
            "--preset",
            "--data",
            "--format",
            "--out",
        ],
    )?;
    let root = root(args)?;
    let includes = repeated(args, "--include")?;
    let data = repeated(args, "--data")?;
    let preset = value(args, "--preset")?.map(PathBuf::from);
    let out = value(args, "--out")?.map(PathBuf::from);
    let format = output_format(args)?;
    crate::extract::run(
        &root,
        &includes,
        preset.as_deref(),
        &data,
        out.as_deref(),
        &format,
    )
}
fn apply(args: &[String]) -> Result<i32, String> {
    reject_unknown(args, &["--table", "--root", "--dry-run", "--require-all"])?;
    let path = required_path(args, "--table")?;
    let code = crate::apply_strings::run(
        &path,
        &root(args)?,
        args.iter().any(|v| v == "--dry-run"),
        args.iter().any(|v| v == "--require-all"),
    )?;
    Ok(code)
}
fn substrings(args: &[String]) -> Result<i32, String> {
    reject_unknown(args, &["--table", "--min-len"])?;
    let min = value(args, "--min-len")?
        .map(|v| {
            v.parse::<usize>()
                .map_err(|_| "invalid --min-len".to_owned())
        })
        .transpose()?
        .unwrap_or(4);
    crate::substrings::run(&required_path(args, "--table")?, min)
}
fn detect(args: &[String]) -> Result<i32, String> {
    reject_unknown(
        args,
        &[
            "--root",
            "--lexicon",
            "--exceptions",
            "--scope",
            "--exclude",
            "--include",
            "--format",
            "--out",
        ],
    )?;
    let scopes = value(args, "--scope")?.unwrap_or_else(|| "idents,strings,comments,paths".into());
    let out = value(args, "--out")?.map(PathBuf::from);
    let format = output_format(args)?;
    crate::french::run(
        &root(args)?,
        value(args, "--lexicon")?.as_deref().map(Path::new),
        value(args, "--exceptions")?.as_deref().map(Path::new),
        &scopes,
        &repeated(args, "--exclude")?,
        &repeated(args, "--include")?,
        out.as_deref(),
        &format,
    )
}
fn reject_unknown(args: &[String], known: &[&str]) -> Result<(), String> {
    let switches: BTreeSet<&str> = known.iter().copied().collect();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg.starts_with('-') && !switches.contains(arg) && arg != "-h" && arg != "--help" {
            return Err(format!("unknown option: {arg}"));
        }
        if switches.contains(arg) && !matches!(arg, "--dry-run" | "--require-all") {
            i += 1;
            if i >= args.len() {
                return Err(format!("{arg} requires a value"));
            }
        }
        i += 1;
    }
    Ok(())
}
fn output_format(args: &[String]) -> Result<String, String> {
    let format = value(args, "--format")?.unwrap_or_else(|| "tsv".into());
    if format != "tsv" && format != "json" {
        return Err(format!("unsupported output format: {format}"));
    }
    Ok(format)
}
