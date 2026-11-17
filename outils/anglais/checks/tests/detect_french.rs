pub mod common;
use common::{project, run, stdout, write_file};

fn setup_lexicon(dir: &std::path::Path) {
    write_file(
        dir,
        "lexicon.tsv",
        "equipement\tdevice\t\nmessage\tmessage\tsame\nbonjour\thello\t\nancien\told\t\n",
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_reports_lexicon_words_in_idents_strings_and_comments() {
    let dir = project();
    setup_lexicon(dir.path());
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn equipement() { let _ = \"bonjour\"; } // ancien\n",
    );
    let output = run(
        &[
            "detect-french",
            "--lexicon",
            "lexicon.tsv",
            "--scope",
            "idents,strings,comments",
        ],
        dir.path(),
    );
    let result = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(result.contains("idents") && result.contains("strings") && result.contains("comments"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_reports_closed_list_and_accents() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn sample() { let _ = \"les pour é\"; }\n",
    );
    let output = run(&["detect-french", "--scope", "strings"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("les") && stdout(&output).contains("pour"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_ignores_same_flag_and_english() {
    let dir = project();
    setup_lexicon(dir.path());
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn same() { let _ = \"message hello\"; }\n",
    );
    let output = run(
        &[
            "detect-french",
            "--lexicon",
            "lexicon.tsv",
            "--scope",
            "idents,strings",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_exceptions_by_path_and_word() {
    let dir = project();
    setup_lexicon(dir.path());
    write_file(
        dir.path(),
        "exceptions.txt",
        "src/**:equipement  # protocol name\n",
    );
    write_file(dir.path(), "src/lib.rs", "fn equipement() {}\n");
    let output = run(
        &[
            "detect-french",
            "--lexicon",
            "lexicon.tsv",
            "--exceptions",
            "exceptions.txt",
            "--scope",
            "idents",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_skips_requirement_ids_and_urls() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "// exigence: NSO-DEVICE-ARBRE-02 https://example.invalid/pour\nfn sample() {}\n",
    );
    let output = run(&["detect-french", "--scope", "comments"], dir.path());
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_scope_selects_what_is_scanned() {
    let dir = project();
    setup_lexicon(dir.path());
    write_file(dir.path(), "src/lib.rs", "// bonjour\nfn sample() {}\n");
    let output = run(
        &[
            "detect-french",
            "--lexicon",
            "lexicon.tsv",
            "--scope",
            "strings",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_text_scope_scans_markdown_and_yaml() {
    let dir = project();
    write_file(dir.path(), "README.md", "bonjour\n");
    write_file(dir.path(), "settings.yaml", "title: bonjour\n");
    let output = run(&["detect-french", "--scope", "text"], dir.path());
    let result = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(result.contains("README.md") && result.contains("settings.yaml"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_comments_scope_covers_hash_and_xml_comments() {
    let dir = project();
    write_file(dir.path(), "settings.yaml", "# bonjour\nvalue: bonjour\n");
    write_file(dir.path(), "script.sh", "# bonjour\necho bonjour\n");
    write_file(
        dir.path(),
        "page.xml",
        "<root><!-- bonjour --><value>bonjour</value></root>\n",
    );
    let output = run(&["detect-french", "--scope", "comments"], dir.path());
    let result = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        result.contains("settings.yaml")
            && result.contains("script.sh")
            && result.contains("page.xml")
            && !result.contains("value: bonjour")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_paths_scope_checks_file_names() {
    let dir = project();
    write_file(dir.path(), "src/equipement.rs", "fn sample() {}\n");
    let output = run(&["detect-french", "--scope", "paths"], dir.path());
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("equipement.rs"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_exclude_globs() {
    let dir = project();
    write_file(dir.path(), "src/ignored.rs", "// bonjour\nfn sample() {}\n");
    let output = run(
        &[
            "detect-french",
            "--scope",
            "comments",
            "--exclude",
            "src/**",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_suggestion_comes_from_lexicon() {
    let dir = project();
    setup_lexicon(dir.path());
    write_file(dir.path(), "src/lib.rs", "fn equipement() {}\n");
    let output = run(
        &[
            "detect-french",
            "--lexicon",
            "lexicon.tsv",
            "--scope",
            "idents",
        ],
        dir.path(),
    );
    assert!(stdout(&output).contains("device"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_include_and_recursive_glob() {
    let dir = project();
    write_file(dir.path(), "a/notes.md", "bonjour le monde\n");
    write_file(dir.path(), "a/data.yaml", "texte: bonjour le monde\n");
    write_file(dir.path(), "b/data.yaml", "texte: bonjour le monde\n");
    let output = run(
        &[
            "detect-french",
            "--scope",
            "text",
            "--include",
            "a",
            "--exclude",
            "**/*.md",
        ],
        dir.path(),
    );
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(text.contains("a/data.yaml"));
    assert!(!text.contains("notes.md"));
    assert!(!text.contains("b/data.yaml"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_detect_french_exception_wildcard_word() {
    let dir = project();
    write_file(dir.path(), "out/run.log", "bonjour le monde\n");
    write_file(dir.path(), "exceptions.txt", "out/**:*  # generated\n");
    let output = run(
        &[
            "detect-french",
            "--scope",
            "text",
            "--exceptions",
            "exceptions.txt",
        ],
        dir.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}
