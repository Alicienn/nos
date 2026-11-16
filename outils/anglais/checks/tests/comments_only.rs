pub mod common;
use common::{copy_fixture, project, run, stdout, write_file};
use std::process::Command;

fn pair(dir: &std::path::Path, old: &str, new: &str, path: &str) {
    write_file(dir, &format!("old/{path}"), old);
    write_file(dir, &format!("new/{path}"), new);
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_accepts_translated_line_and_doc_comments() {
    let fixture = copy_fixture("comments");
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        fixture.path(),
    );
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_rejects_renamed_identifier() {
    let dir = project();
    pair(
        dir.path(),
        "fn old_name() {}\n",
        "fn new_name() {}\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("lib.rs"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_rejects_changed_string_literal() {
    let dir = project();
    pair(
        dir.path(),
        "fn f() { let _ = \"old\"; }\n",
        "fn f() { let _ = \"new\"; }\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(!stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_rejects_changed_attribute_other_than_doc_text() {
    let dir = project();
    pair(
        dir.path(),
        "#[derive(Clone)]\n#[cfg(test)]\n#[doc = \"old\"]\nstruct Item;\n",
        "#[derive(Debug)]\n#[cfg(feature = \"x\")]\n#[doc = \"new\"]\nstruct Item;\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("lib.rs"));

    let doc_only = project();
    pair(
        doc_only.path(),
        "#[doc = \"old text\"]\nstruct Item;\n",
        "#[doc = \"translated text\"]\nstruct Item;\n",
        "lib.rs",
    );
    let doc_output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        doc_only.path(),
    );
    assert!(doc_output.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_doctest_code_must_be_identical() {
    let dir = project();
    pair(
        dir.path(),
        "/// Example\n/// ```\n/// let old = 1;\n/// ```\n/// // old comment\n/// # use old::Type;\nfn f() {}\n",
        "/// Exemple traduit\n/// ```\n/// let old = 2;\n/// ```\n/// // commentaire traduit\n/// # use new::Type;\nfn f() {}\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("lib.rs"));

    let hidden = project();
    pair(
        hidden.path(),
        "/// ```\n/// # use old::Type;\n/// ```\nfn f() {}\n",
        "/// ```\n/// # use new::Type;\n/// ```\nfn f() {}\n",
        "lib.rs",
    );
    let hidden_output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        hidden.path(),
    );
    assert_eq!(hidden_output.status.code(), Some(1));

    let translated_line = project();
    pair(
        translated_line.path(),
        "/// ```\n/// // old comment\n/// ```\nfn f() {}\n",
        "/// ```\n/// // translated comment\n/// ```\nfn f() {}\n",
        "lib.rs",
    );
    let line_output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        translated_line.path(),
    );
    assert!(line_output.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_rejects_added_removed_and_renamed_files() {
    let dir = project();
    write_file(dir.path(), "old/kept.rs", "fn kept() {}\n");
    write_file(dir.path(), "new/kept.rs", "fn kept() {}\n");
    write_file(dir.path(), "old/removed.rs", "fn removed() {}\n");
    write_file(dir.path(), "new/added.rs", "fn added() {}\n");
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(!stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_git_mode_compares_base_to_worktree() {
    let dir = project();
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() {\n    // old comment\n}\n",
    );
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.email", "test@example.invalid"])
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["config", "user.name", "Test Runner"])
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-qm", "fixture"])
            .current_dir(dir.path())
            .status()
            .unwrap()
            .success()
    );
    write_file(
        dir.path(),
        "src/lib.rs",
        "fn f() {\n    // translated comment\n}\n",
    );
    let output = run(&["check-comments-only", "HEAD", "--repo", "."], dir.path());
    assert!(output.status.success() && stdout(&output).is_empty());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_old_dir_new_dir_mode() {
    let dir = project();
    pair(
        dir.path(),
        "// old words\nfn f() {}\n",
        "// new words\nfn f() {}\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert!(output.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_path_prefix_limits_the_scope() {
    let dir = project();
    pair(
        dir.path(),
        "fn f() {}\n",
        "fn changed() {}\n",
        "inside/lib.rs",
    );
    pair(
        dir.path(),
        "fn g() {}\n",
        "fn renamed() {}\n",
        "outside/lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
            "--path",
            "inside",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stdout(&output).contains("inside/lib.rs") && !stdout(&output).contains("outside/lib.rs")
    );
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_protected_ids_must_survive() {
    let dir = project();
    pair(
        dir.path(),
        "// exigence: RFC6241-7.2-MUST-3 WP12 https://example.invalid exigence-na: ID reason\nfn f() {}\n",
        "// exigence: RFC9999-1.1-MUST-1 WP13 https://other.invalid exigence-na: NEW reason\nfn f() {}\n",
        "lib.rs",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("lib.rs"));
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_comment_ratio_bounds() {
    let dir = project();
    let old = format!("{}fn f() {{}}\n", "// old comment\n".repeat(10));
    let new = "fn f() {}\n".to_string();
    pair(dir.path(), &old, &new, "lib.rs");
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout(&output).contains("ratio") || !stdout(&output).is_empty());

    let too_many = project();
    let short_old = format!("{}fn f() {{}}\n", "// note\n".repeat(5));
    let long_new = format!("{}fn f() {{}}\n", "// note\n".repeat(10));
    pair(too_many.path(), &short_old, &long_new, "lib.rs");
    let upper = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        too_many.path(),
    );
    assert_eq!(upper.status.code(), Some(1));

    let few = project();
    pair(
        few.path(),
        "// one\n// two\nfn f() {}\n",
        "fn f() {}\n",
        "lib.rs",
    );
    let below_minimum = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        few.path(),
    );
    assert!(below_minimum.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_hash_comment_files() {
    let dir = project();
    pair(
        dir.path(),
        "#!/bin/sh\n# old comment\nVALUE='old'\n",
        "#!/bin/sh\n# commentaire traduit\nVALUE='old'\n",
        "script.sh",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert!(output.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_xml_comments() {
    let dir = project();
    pair(
        dir.path(),
        "<root><!-- old comment --><value>same</value></root>\n",
        "<root><!-- commentaire --><value>same</value></root>\n",
        "file.xml",
    );
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert!(output.status.success());
}

// exigence: BRIEF-PROD-9
#[test]
fn nc_comments_only_unparsable_rust_exits_3() {
    let dir = project();
    pair(dir.path(), "fn f() {}\n", "fn broken( {\n", "lib.rs");
    let output = run(
        &[
            "check-comments-only",
            "--old-dir",
            "old",
            "--new-dir",
            "new",
        ],
        dir.path(),
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(common::stderr(&output).contains("lib.rs"));
}
