# J9 English Migration Tools (`nos-rename` and `nos-english-check`)

Reference user guide from contract `WP901` (sections 4, 5, and 6). Both Rust projects are **standalone** (outside the root Cargo workspace, empty `[workspace]` table, no shared code) and are launched via their dedicated wrapper scripts.

---

## 1. Building and Running

The launchers automatically compile in `--release` mode under `${NOS_TOOLS_TARGET:-$HOME/nos-target}/` when the binary is missing or sources have changed, then run the binary with the same arguments without writing anything into the repository:

- **Renaming tool (`nos-rename`)**:
  ```bash
  tools/anglais/bin/rename.sh <subcommand> [options]
  ```
  Project: `tools/anglais/rename/` (target directory `anglais-rename`).
  Dependencies: `syn` (`full`, `visit`, `extra-traits`), `proc-macro2` (`span-locations`), `walkdir`, `serde` (`derive`), `serde_json` (`tempfile` in tests).

- **Checking and text tool (`nos-english-check`)**:
  ```bash
  tools/anglais/bin/english-check.sh <subcommand> [options]
  ```
  Project: `tools/anglais/checks/` (target directory `anglais-checks`).
  Dependencies: `syn` (`full`, `visit`, `extra-traits`), `proc-macro2` (`span-locations`), `walkdir`, `serde` (`derive`), `serde_json`, `sha2` (`tempfile` in tests).

### Common Options

| Option | Default | Description |
|---|---|---|
| `--root <dir>` | `.` | Repository or directory root to inspect |
| `--include <path>` | `crates`, `fuzz`, `tests`, `profiles`, `bench`, `banc`, `deploy`, `demo` | Analysis root (repeatable; if no default root exists under `--root`, analyzes `--root`) |
| `--format tsv\|json` | `tsv` | Output format |
| `--out <file>` | stdout | Output file |
| `-h`, `--help` | — | Display usage (exit code `0`) |

Directories always ignored by default: `target/`, `.git/`, `tools/`, `agentwork/`, `connaissances/`.

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success, no finding / no violation |
| `1` | Finding or violation (collision, keyword, ambiguity, stale table, rule `R1`–`R5`, `check-comments-only` or `detect-french` failure) |
| `2` | Usage error (unknown subcommand/option, malformed TSV or `exceptions.txt` with file and line) |
| `3` | Rust file unparseable by `syn` / `proc-macro2` (path printed to stderr) |
| `4` | I/O error (or git error) |

---

## 2. File Formats (`tools/anglais/data/`)

All TSV files use **UTF-8**, **LF** line endings, **tab-separated** columns (`\t`), **no header**; empty lines and `#` comments are ignored. Cell escapes: `\t`, `\n`, `\\`.

| File | Columns | Role |
|---|---|---|
| `words.tsv` | `word`, `count`, `example_idents` | Words extracted from identifiers (`inventory --words`) |
| `lexicon.tsv` | `fr`, `en`, `flags` | French word -> English word; `flags` empty or `same` |
| `glossary.tsv` | `fr`, `en`, `kinds` | French identifier -> English identifier (`kinds` optional) |
| `files.tsv` | `old_path`, `new_path`, `alias` | File/directory renames (`alias` optional: `old->new`) |
| `strings.tsv` | `text`, `translation`, `flags`, `locations` | Extracted strings (decoded `text` and `translation`) |
| `public-surface.tsv` | `kind`, `fr`, `en`, `where` | Externally visible names (`--preset`) |
| `exceptions.txt` | `<path_glob>:<word>  # reason` | Exceptions for `detect-french` (`*:exigence` for the whole repository) |
| `serde-keys.tsv` | `file`, `container`, `kind`, `old_ident`, `new_ident`, `old_key`, `new_key`, `source`, `traits` | Serialization keys changed by renames |

---

## 3. `nos-rename` Subcommands

- **`inventory [--lexicon <lexicon.tsv>] [--only-french] [--words] [--paths] [--with-occurrences]`**
  - Walks `.rs` files under the roots (`proc-macro2` `Ident` tokens, macros included, classified by `syn`).
  - Columns: `ident`, `kinds` (sorted list among `fn`, `method`, `struct`, `enum`, `variant`, `field`, `trait`, `type`, `const`, `static`, `mod`, `macro`, `local`, `param`, `test`, `generic`, `lifetime`, `label`, `ref`), `count`, `files`, `french` (`yes`, `no`, `unknown`), `first_location` (`path:line:col`). `ref` = never declared in roots (never renamed).
  - `--only-french`: keeps only `french=yes` (excluding `ref`).
  - `--words`: produces `words.tsv`.
  - `--paths`: lists files and directories (`path`, `kind` `file`|`dir`, `french`).
  - `--with-occurrences`: adds `occurrence\t<ident>\t<path>:<line>:<col>` (JSON: `occurrences` field).

- **`check-collisions --glossary <glossary.tsv>`**
  - Rules: `C1` duplicate `fr` key; `C2` `en` is a Rust 2024 keyword (`gen` included) or non-ASCII `[A-Za-z_][A-Za-z0-9_]*`; `C3` collision in the same scope (crate, module, container type for fields/variants/methods across all its `impl` blocks, function for locals/params), including against an already-English name; `C4` `en` value also present as an `fr` key; `C5` casing of `en` differs from `fr`.
  - Columns: `rule`, `fr_a`, `fr_b`, `en`, `scope`, `files`. Exit code `1` if any line is emitted.

- **`apply --glossary <glossary.tsv> [--files <files.tsv>] [--dry-run] [--report <file>] [--serde-keys-out <file>] [--specs <dir>] [--done <file>]`**
  - Plans all edits in memory then writes atomically, preserving unrelated formatting and comments.
  - Replaces: `Ident` tokens (excluding `ref`, `r#name` keeps `r#`), implicit captures in format macros / `tracing` / `#[error("...")]`, backtick references and intra-doc links in comments and `#[doc = "..."]`, modules (`mod name;`, `name.rs`, `name/`), Cargo targets and entries in `Cargo.toml`, `#[path = "..."]`.
  - `--files`: renames files/directories and replaces whole-word references and `alias` in Rust literals, YAML, JSON, TOML, Markdown, shell scripts, and specs.
  - `--specs` (default `agentwork/packages`) + `--done`: rewrites `inputs`, `outputs`, `owns`, `locked_tests`, `done_when`, and `Verify:` of incomplete specs.
  - Writes `--report` (`file`, `kind`, `old`, `new`, `count`) and `serde-keys.tsv` next to the glossary (unless `--dry-run` or `--serde-keys-out`). Re-parses every modified `.rs` with `syn::parse_file` (full rollback and exit code `3` on failure). Idempotent on a second pass.

- **`serde-keys --glossary <glossary.tsv>`**
  - Without modifying files, produces `serde-keys.tsv` for renamed fields/variants of types deriving `Serialize` or `Deserialize`.
  - `source`: `ident`, `rename_all:<style>`, `rename:<literal>` (`old_key == new_key`), or `alias:<literal>`. Lists manual `impl Serialize`/`Deserialize` on stderr.

- **`rewrite-data --serde-keys <serde-keys.tsv> --files <pattern>... [--values] [--dry-run] [--report <file>]`**
  - Rewrites `old_key` -> `new_key` in key position only across selected YAML, JSON, and TOML files (preserving formatting and comments).
  - `--values`: also rewrites whole scalar values equal to `old_key` for `variant` rows.
  - Ambiguous key (multiple `new_key` or conflict with `rename:`): skipped, reported on stderr, exit code `1`. Never runs on YANG data.

---

## 4. `nos-english-check` Subcommands

- **`extract-strings [--preset <public-surface.tsv>] [--data <pattern>...]`**
  - Writes `strings.tsv` sorted by `text` (decoded values, empty `translation` outside `--preset`).
  - Sorted flags: `data`, `format`, `ident-like`, `log`, `path-like`, `preset`, `serde-attr`, `test`.
  - Excludes `b"..."`, `'c'`, strings without letters, `include_str!`, `include_bytes!`, `env!`, `option_env!`, `concat!`, `cfg`, `cfg_attr`, `path`, `link`, `extern`, `#[doc = "..."]`.
  - `--data`: YAML/JSON string values (not keys), location `path:line`.

- **`apply-strings --table <strings.tsv> [--dry-run] [--require-all]`**
  - Validates first with `check-table`. Empty translations skipped with a warning (or exit code `1` with `--require-all`).
  - Verifies at each location that the decoded literal equals `text` (otherwise stale table: exit code `1`), then replaces preserving literal form (`"..."`, `r#"..."#`, single YAML/JSON value on its line). All or nothing.

- **`check-table --table <strings.tsv>`**
  - Checks rows with non-empty `translation`: `R1` same format placeholders (implicit in order, named/positional reorderable); `R2` same number of `\n`; `R3` same leading and trailing whitespace; `R4` `` `...` ``, `--option`, and `<placeholder>` preserved; `R5` no tabs or unescaped `\r`/newlines.
  - Output: `line`, `rule`, `text`, `translation`. Exit code `1` on violation.

- **`check-substrings --table <strings.tsv> [--min-len <n>]`** (default `4`)
  - Any `test` or `data` string contained in a source message (neither `test` nor `data`) must have its translation contained in the message's translation (case-sensitive).
  - Output: `test_text`, `test_translation`, `message_text`, `message_translation`. Exit code `1` on violation.

- **`check-comments-only <base> [--repo <dir>] [--path <prefix>]... [--min-comment-ratio <f>] [--max-comment-ratio <f>]`** or **`--old-dir <dir> --new-dir <dir> [--path ...]`**
  - Proves only comments changed (`.rs`: `proc-macro2` tokens outside comments and `#[doc = "..."]`, doctests identical except `//` lines; `.yaml`/`.yml`/`.toml`/`.sh`/`.py`/`Makefile`/`Dockerfile`: outside `#` except `#!`; `.xml`/`.tmpl`: outside `<!-- -->`).
  - Rejects file additions, deletions, or renames. Verifies preservation of requirement IDs, `RFC<n>`, `WP<n>`, URLs, and `exigence:`, `exigence-na:`, `SAFETY:` markers, as well as comment line ratio (`0.9` to `1.3` when >= 5 lines).
  - Output: `path`, `reason`, `old_line`, `new_line`.

- **`detect-french [--lexicon <lexicon.tsv>] [--exceptions <exceptions.txt>] [--scope idents,strings,comments,text,paths] [--exclude <pattern>]...`**
  - Reports French words (lexicon excluding `same`, built-in closed list, French accented letters), excluding requirement IDs, URLs, standalone `exigence:` lines, and `exceptions.txt`.
  - Output: `location`, `scope`, `word`, `suggestion`, `context` (<= 80 chars). Exit code `1` if any word is reported.
