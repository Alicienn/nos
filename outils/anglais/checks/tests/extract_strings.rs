pub mod common;
use common::{project, rows, run, stdout, write_file};

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_decodes_escapes_and_sorts_by_text() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r##"fn f() { let _ = "Zulu"; let _ = "line\nquote\"é"; let _ = "Alpha"; }"##,
    );
    let output = run(&["extract-strings"], dir.path());
    let result = stdout(&output);
    assert!(output.status.success());
    assert!(
        output.status.success()
            && result.find("Alpha").unwrap() < result.find("Zulu").unwrap()
            && result.contains("line\\nquote\\\"é")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_merges_locations_of_identical_texts() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() { let _ = \"Repeated phrase\";\n let _ = \"Repeated phrase\"; }\n",
    );
    let output = run(&["extract-strings"], dir.path());
    assert!(rows(&output).iter().any(|row| {
        row.first().is_some_and(|value| value == "Repeated phrase")
            && row.last().is_some_and(|value| {
                let locations: Vec<&str> = value.split(' ').collect();
                locations.len() == 2
                    && locations.iter().all(|location| {
                        location.starts_with("src/lib.rs:") && location.matches(':').count() == 2
                    })
                    && locations[0].starts_with("src/lib.rs:1:")
                    && locations[1].starts_with("src/lib.rs:2:")
            })
    }));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_flags_test_format_log_and_serde_attr() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r##"#[cfg(test)] mod tests { #[test] fn check() { assert_eq!(format!("Hello {}", 1), "Hello 1"); } }
fn logged() { tracing::info!("Connected"); }
#[derive(serde::Serialize)] struct Item { #[serde(rename = "item-name")] value: String }
"##,
    );
    let output = run(&["extract-strings"], dir.path());
    let result = stdout(&output);
    assert!(
        result.contains("test")
            && result.contains("format")
            && result.contains("log")
            && result.contains("serde-attr")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_flags_path_like_and_ident_like() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r##"fn f() { let _ = "src/module/file.rs"; let _ = "timeout"; }"##,
    );
    write_file(dir.path(), "src/module/file.rs", "");
    let output = run(&["extract-strings"], dir.path());
    let result = stdout(&output);
    assert!(result.contains("path-like") && result.contains("ident-like"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_skips_bytes_chars_docs_cfg_and_include() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r##"#[doc = "documentation"]
#[cfg(feature = "feature-name")]
const BYTE: &[u8] = b"byte text";
fn f() { let _ = 'c'; let _ = include_str!("file.txt"); let _ = env!("VALUE_NAME"); let _ = "1234"; }
"##,
    );
    let output = run(&["extract-strings"], dir.path());
    let result = stdout(&output);
    assert!(output.status.success());
    assert!(
        !result.contains("documentation")
            && !result.contains("byte text")
            && !result.contains("feature-name")
            && !result.contains("file.txt")
            && !result.contains("VALUE_NAME")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_raw_and_multiline_literals() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r###"fn f() { let _ = r##"raw "text"##; let _ = "first\
    second"; }"###,
    );
    let output = run(&["extract-strings"], dir.path());
    let result = stdout(&output);
    // r##"raw "text"## : le dernier guillemet appartient au délimiteur, la valeur est `raw "text`.
    // La continuation `\` en fin de ligne est gardée (retour à la ligne et espaces), comme avant.
    assert!(
        result.contains("raw \\\"text\t")
            && !result.contains("raw \\\"text\\\"")
            && result.contains("first\\n    second\t")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_preset_fills_translation_and_flags_preset() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        r#"fn f() { let _ = "Old label"; }"#,
    );
    write_file(
        dir.path(),
        "public-surface.tsv",
        "string\tOld label\tNew label\tlib.rs\n",
    );
    let output = run(
        &["extract-strings", "--preset", "public-surface.tsv"],
        dir.path(),
    );
    let result = stdout(&output);
    assert!(result.contains("New label") && result.contains("preset"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_extract_data_collects_yaml_and_json_values_not_keys() {
    let dir = project();
    write_file(dir.path(), "data.yml", "display: Hello there\n");
    write_file(
        dir.path(),
        "data.json",
        "{\n  \"title\": \"Welcome home\"\n}\n",
    );
    let output = run(
        &["extract-strings", "--data", "*.yml", "--data", "*.json"],
        dir.path(),
    );
    let result = stdout(&output);
    assert!(
        result.contains("Hello there")
            && result.contains("Welcome home")
            && result.contains("data.yml:1")
            && result.contains("data.json:2")
            && !result.contains("display")
            && !result.contains("title")
    );
}
