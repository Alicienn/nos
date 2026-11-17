# Requirement traceability (WP012)

Automatic report of the covered and uncovered requirements. Brief: an uncovered MUST requirement blocks the
end of the milestone it belongs to.

```
python3 outils/tracabilite/rapport.py --jalon J<N> [--racine <folder>] [--sortie <file.md>]
python3 outils/tracabilite/rapport.py --toutes     [--racine <folder>] [--sortie <file.md>]
```

`--racine` defaults to the repository root. Without `--sortie`, the report is printed before the summary.
The summary fits on one line: `J0: 57 requirements, 50 covered, 4 not applicable, 3 uncovered of which 2 MUST`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | no error and no uncovered MUST in the scope (`--toutes`: no error) |
| 1 | at least one uncovered MUST (`--jalon` only), or a citation, spec or requirements-file error |
| 2 | usage error: malformed milestone (J0 to J8), missing arguments, `connaissances/exigences/` folder absent |

## Scope of a milestone

The scope of `J<N>` is the set of identifiers of the `exigences:` field in the header of **each** spec
`agentwork/packages/WP<N>*.md` (the digit after `WP` is the milestone). Group references are
expanded by `outils/exigences/ids.py` (`expand`).

- An NSO group reference (`NSO-DEVICE`, `NSO-TXN-ROLLBACK`) keeps only the requirements whose `jalon` column
  is less than or equal to `J<N>` (`après v1.0` never enters). A precisely cited NSO identifier always
  enters the scope.
- Level: that of the identifier for RFCs (`MUST` or `SHOULD`), `MUST` for `BRIEF-*` and `NSO-*`.
- References listed apart ("Unexpanded references"), without blocking: `gNMI-spec` and its sections, an NSO
  group that has no requirement yet, an RFC or brief section or range without MUST or SHOULD
  (`RFC6241-8.2` for example).
- An invalid reference, an unknown RFC or an unknown precise identifier in a spec is an **error**.
- With `--jalon`, an empty scope (no spec `WP<N>*.md`, or none with an `exigences:` field) is an
  **error** (code 1).
- An NSO requirement whose `jalon` column is neither `J1` to `J8` nor `après v1.0` is an **error** (code 1).

## Recognized citations

Only a comment that **starts the line** counts; similar text inside a string is ignored.

| Where | Form |
|---|---|
| Rust: `crates/**/tests/**/*.rs`, `crates/**/src/**/*.rs`, `fuzz/fuzz_targets/*.rs` | `//` comment followed by `exigence: <ID>[, <ID>...]` or by `exigence-na: <ID> <reason>` |
| Python: `outils/**/test_*.py`, `crates/nos-compat/python/tests/**/*.py` | same with `#` |
| Scenarios: `tests/bout-en-bout/**/*.yaml` | `exigences:` list at column 0 (`[a, b]` or dash list) and `#` comments |

- A citation is a **precise** identifier. A group reference (`RFC6241-7.5`, `BRIEF-PERF-1..9`) gives the
  error "citation too broad"; an identifier absent from `connaissances/exigences/` gives "unknown
  identifier"; any other form gives "invalid identifier".
- `exigence-na` requires a non-empty reason (otherwise error, and the requirement stays uncovered). The
  requirement becomes "not applicable": it does not block, and the report gives the reason and the location
  for the human validation of the milestone. A requirement that is both cited and declared not applicable
  counts as covered.
- `exigence: —` (or `–`, `-`, `aucune`) says explicitly that a test covers no requirement. Accepted
  **only** in files under `outils/` (neither coverage nor error); elsewhere (`crates/`, `fuzz/`,
  `tests/`) it is the error "citation without requirement" (code 1).
- **Only tests cover.** Citations in `crates/**/tests/**`, `fuzz/**`, `tests/bout-en-bout/**`,
  `outils/**/test_*.py` and `crates/nos-compat/python/tests/**` cover. A citation in `crates/**/src/**`
  is read and checked (known and precise identifier) but does not cover: all of `src/` counts as production
  code, `#[cfg(test)]` modules are not distinguished. The requirement stays uncovered and the report also
  lists it under "Cited only in code, without test".
- Citations in the specs (`agentwork/packages/`), in the reports and in `connaissances/` do not count.

## Report

Markdown without a date, hence identical from one run to the next. Sections: Summary, Uncovered MUST,
Uncovered SHOULD, Not applicable, Covered, Cited only in code without test, Unexpanded references, Errors.
Uncovered requirements carry the text (RFC and brief only) and the specs that cite them. The text of NSO
requirements never appears. Covered ones give the number of citations and the first three locations.

## Tests

`python3 -m pytest -q outils/tracabilite`: each test builds a small repository in a temporary folder and
runs `rapport.py --racine`.
