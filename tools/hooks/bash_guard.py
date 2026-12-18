"""PreToolUse hook (Bash, Monitor, PowerShell): allowlist of the subagents' commands (WP001).

Allowed (each segment of the command, after any assignments from the ALLOWED_ASSIGNMENTS list):
  git <subcommand of GIT_ALLOWED>  (global options allowed before: --no-pager, -C <worktree path>);
  cargo [+toolchain] <subcommand of CARGO_ALLOWED>; containerlab;
  python3 / python with a script under tools/, or -m pytest / -m coverage with public project paths;
  bash / sh with a script under tools/, or agentwork/scripts/prepare-worktree.sh;
  direct execution of such a script; mkdir -p <relative path>; rm -rf target/<...>;
  wsl / wsl.exe -e bash -c|-lc '<command>': the inner command is checked with the same list,
  plus `source ~/.nos-env` (or `. ~/.nos-env`) and `cd <path inside the worktree>`.
Denied: everything else. The characters that bash expands without the analysis here seeing them ($, `, {, }, ~ other than
`~/.nos-env`) are denied everywhere.

Known limit: an allowed program (cargo, python3 tools/..., bash tools/...) runs code that the agent
can write (build.rs, tests, scripts). The allowlist limits accidents and direct actions
(network, push, forbidden reads), not a deliberately hostile agent; the gate and the review complete it.

The main checkout of the repository (the orchestrator's workstation) is exempt: see hook_common.is_main_checkout.
The PowerShell tool is denied outright to subagents (`--powershell`).
"""

from __future__ import annotations

import os
import re
import shlex
import sys
from typing import List, Optional, Tuple

try:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import hook_common  # noqa: E402
except BaseException as _e:  # import failure = denial, never a pass-through
    print(f"[hook NOS] denied: hook unusable ({_e!r})", file=sys.stderr)
    sys.exit(2)

BLOCKED_OUTRIGHT = ["`", "$", "<(", ">(", "{", "}"]
FORBIDDEN_WORDS = {"eval", "exec", "sudo", "printenv", "source", "."}
GIT_ALLOWED = {"status", "diff", "log", "show", "add", "commit", "rev-parse", "rm", "mv", "restore", "ls-files",
              "grep", "blame", "merge-base", "cat-file", "branch", "switch", "checkout", "stash", "describe",
              "shortlog", "check-ignore", "ls-tree", "whatchanged"}
GIT_FORBIDDEN_OPTIONS = {"--exec-path", "--git-dir", "--work-tree", "--config-env", "--upload-pack",
                          "--receive-pack", "--ext-diff", "--output", "--output-directory", "--open-files-in-pager",
                          "--no-index", "--textconv", "--exec", "--pager"}
GIT_FORBIDDEN_SHORT = ("-O", "-c")
CARGO_ALLOWED = {"build", "check", "test", "nextest", "clippy", "fmt", "doc", "run", "bench", "tree", "metadata",
                "llvm-cov", "mutants", "fuzz", "clean", "--version", "-V", "version"}
CARGO_GLOBALS = {"--locked", "--offline", "--frozen", "-q", "--quiet", "-v", "--verbose"}
ALLOWED_ASSIGNMENTS = {"RUST_LOG", "RUST_BACKTRACE", "CARGO_TERM_COLOR", "NEXTEST_PROFILE", "PROPTEST_CASES",
                         "CARGO_INCREMENTAL", "NO_COLOR"}
FIXED_VALUE_ASSIGNMENTS = {"RUSTDOCFLAGS": {"-D warnings", "-Dwarnings"}}
ALLOWED_SCRIPT_PREFIXES = ("tools/",)
PYTEST_ROOTS = ("tools/", "crates/", "testbed/", "tests/")
PYTEST_BARE_ROOTS = ("tools", "crates", "testbed", "tests")
EXACT_SCRIPTS = {"agentwork/scripts/prepare-worktree.sh"}
WRITE_PROTECTED_ZONES = (".claude/", "tools/hooks/", ".git/", ".private/")
RE_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)
RE_TILDE_REVISION = re.compile(r"^[A-Za-z0-9_./-]+~[0-9]*$")
RE_REDIRECTION = re.compile(r"^(\d*)(>>?|<)(&?)(.*)$")


def split_command(command: str) -> List[str]:
    """Split on &&, ||, ;, |, & and newlines, outside quotes."""
    segs, cur, i, q = [], [], 0, None
    while i < len(command):
        c = command[i]
        if q:
            cur.append(c)
            if c == "\\" and q == '"' and i + 1 < len(command):
                cur.append(command[i + 1])
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if c in ("'", '"'):
            q = c
            cur.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < len(command) and command[i + 1] != "\n":
            cur.extend([c, command[i + 1]])
            i += 2
            continue
        if c == "\\" and i + 1 < len(command) and command[i + 1] == "\n":
            i += 2  # line continuation
            continue
        two = command[i:i + 2]
        if two in ("&&", "||"):
            segs.append("".join(cur))
            cur = []
            i += 2
            continue
        if c == "&" and i > 0 and command[i - 1] == ">":
            cur.append(c)  # 2>&1
            i += 1
            continue
        if c in (";", "|", "&", "\n"):
            segs.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    if q:
        raise ValueError("unclosed quote")
    segs.append("".join(cur))
    return [s.strip() for s in segs if s.strip()]


def _safe_relative_path(arg: str) -> bool:
    a = arg.replace("\\", "/")
    if not a or a.startswith("-") or "~" in a or "$" in a:
        return False
    return not hook_common.is_absolute(a) and ".." not in a.split("/")


def _path_in_worktree(arg: str, cwd: Optional[str]) -> bool:
    if _safe_relative_path(arg):
        return True
    a = arg.replace("\\", "/")
    return bool(cwd) and hook_common.is_absolute(a) and "~" not in a and ".." not in a.split("/") and hook_common.within(a, cwd)


def _write_protected(arg: str, cwd: Optional[str]) -> bool:
    if hook_common.is_absolute(arg):
        rel = hook_common.repo_relative(arg, cwd) or ""
    else:
        rel = arg.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
    return rel.startswith(WRITE_PROTECTED_ZONES) or rel in (".claude", ".git")


def _script_path_allowed(arg: str, cwd: Optional[str]) -> bool:
    a = arg[2:] if arg.startswith("./") else arg
    a = a.replace("\\", "/")
    if ".." in a.split("/") or "~" in a:
        return False
    if hook_common.is_absolute(a):
        rel = hook_common.repo_relative(a, cwd)
        if rel is None:
            return False
        a = rel
    return a.startswith(ALLOWED_SCRIPT_PREFIXES) or a in EXACT_SCRIPTS


def _extract_redirections(words: List[str], cwd: Optional[str]) -> Tuple[List[str], Optional[str]]:
    rest, i = [], 0
    while i < len(words):
        m = words[i]
        r = RE_REDIRECTION.match(m)
        if r and (m.startswith((">", "<")) or r.group(1)):
            target = r.group(4)
            if r.group(3) == "&":
                if target.isdigit() or target == "-":
                    i += 1
                    continue
                return rest, f"redirection not allowed: {m}"
            if not target:
                if i + 1 >= len(words):
                    return rest, f"redirection without a target: {m}"
                target = words[i + 1]
                i += 1
            if target == "/dev/null":
                i += 1
                continue
            if not _safe_relative_path(target):
                return rest, f"redirection to an absolute path or one with '..': {target}"
            if r.group(2) != "<" and _write_protected(target, cwd):
                return rest, f"redirection to a protected file: {target}"
            i += 1
            continue
        rest.append(m)
        i += 1
    return rest, None


def _assignment_allowed(word: str) -> Optional[str]:
    m = RE_ASSIGNMENT.match(word)
    if not m:
        return "not an assignment"
    name, val = m.group(1), m.group(2)
    if name in ALLOWED_ASSIGNMENTS:
        return None
    if name in FIXED_VALUE_ASSIGNMENTS and val in FIXED_VALUE_ASSIGNMENTS[name]:
        return None
    return f"variable assignment not allowed: {name}"


def _check_git(args: List[str], cwd: Optional[str]) -> Optional[str]:
    j = 0
    while j < len(args) and args[j].startswith("-"):
        a = args[j]
        if a in ("--no-pager", "-P"):
            j += 1
            continue
        if a == "-C" and j + 1 < len(args):
            if not _path_in_worktree(args[j + 1], cwd):
                return f"git -C outside the worktree: {args[j + 1]}"
            j += 2
            continue
        return f"global git option not allowed: {a}"
    if j >= len(args):
        return "git without a subcommand"
    subcommand = args[j]
    if subcommand not in GIT_ALLOWED:
        return f"forbidden subcommand: git {subcommand}"
    for a in args[j + 1:]:
        if a == "--":
            break
        base = a.split("=", 1)[0]
        if base.startswith("--") and len(base) >= 3:
            # git accepts unique prefixes of long options: --outp = --output
            for forbidden in GIT_FORBIDDEN_OPTIONS:
                if forbidden.startswith(base) or base == forbidden:
                    return f"forbidden git option: {a}"
        elif base in GIT_FORBIDDEN_OPTIONS:
            return f"forbidden git option: {a}"
        if not a.startswith("--") and a.startswith(GIT_FORBIDDEN_SHORT):
            return f"forbidden git option: {a}"
    if subcommand == "branch" and any(a in ("-m", "-M", "--move", "-c", "-C", "--copy") for a in args[j + 1:]):
        return "git branch: rename and copy not allowed"
    return None


def _check_cargo(args: List[str], cwd: Optional[str]) -> Optional[str]:
    j = 0
    while j < len(args) and (args[j].startswith("+") or args[j] in CARGO_GLOBALS):
        j += 1
    if j >= len(args):
        return "cargo without a subcommand"
    subcommand = args[j]
    if subcommand not in CARGO_ALLOWED:
        return f"forbidden subcommand: cargo {subcommand}"
    rest = args[j + 1:]
    for k, a in enumerate(rest):
        name, _, val = a.partition("=")
        if a.startswith("-Z"):
            return f"cargo option not allowed: {a}"
        if name in ("--manifest-path", "--target-dir", "--config", "-Z", "--output", "-o", "--output-dir", "--dir"):
            v = val if val else (rest[k + 1] if k + 1 < len(rest) else "")
            if name in ("--config", "-Z"):
                return f"cargo option not allowed: {name}"
            if not _safe_relative_path(v):
                return f"cargo {name}: path not allowed ({v})"
    return None


def check_segment(seg: str, cwd: Optional[str], in_wsl: bool) -> Optional[str]:
    try:
        words = shlex.split(seg, posix=True)
    except ValueError as e:
        return f"unreadable command ({e})"
    words, err = _extract_redirections(words, cwd)
    if err:
        return err
    while words and RE_ASSIGNMENT.match(words[0]):
        r = _assignment_allowed(words[0])
        if r:
            return r
        words = words[1:]
    if not words:
        return "assignment alone (not allowed)"
    prog, args = words[0], words[1:]
    base = prog.replace("\\", "/").rsplit("/", 1)[-1]

    if in_wsl and base in ("source", ".") and args == ["~/.nos-env"]:
        return None
    for a in (words if prog not in ("wsl", "wsl.exe") else words[:1]):
        if prog == "git" and RE_TILDE_REVISION.match(a):
            continue  # HEAD~1: bash does not expand a ~ placed in the middle of a word
        if "~" in a:
            return f"character ~ not allowed: {a}"
    if base in FORBIDDEN_WORDS:
        return f"forbidden program: {base}"
    if base == "env":
        rest = list(args)
        if not rest or all(RE_ASSIGNMENT.match(a) for a in rest):
            return "env without a program (prints the secrets)"
        while rest and RE_ASSIGNMENT.match(rest[0]):
            r = _assignment_allowed(rest[0])
            if r:
                return r
            rest = rest[1:]
        if rest and rest[0].startswith("-"):
            return f"env with the option {rest[0]} (not allowed)"
        return check_segment(" ".join(shlex.quote(a) for a in rest), cwd, in_wsl)
    if base == "set" and not args:
        return "set alone (prints the variables)"
    if base == "export":
        return "export (not allowed)"

    if prog == "git":
        return _check_git(args, cwd)
    if prog == "cargo":
        return _check_cargo(args, cwd)
    if prog == "containerlab":
        return None

    if prog in ("python3", "python"):
        if not args:
            return "python without a script"
        if args[0] == "-m" and len(args) >= 2 and args[1] in ("pytest", "coverage"):
            for a in args[2:]:
                if a in ("run", "report", "html", "xml", "erase", "combine"):
                    continue
                if a.startswith("-"):
                    name, eg, val = a.partition("=")
                    if name in ("-p", "--rootdir", "-c", "--confcutdir", "--override-ini", "-o"):
                        return f"python3 -m {args[1]}: option not allowed ({name})"
                    if eg and val and ("/" in val or "\\" in val) and not _safe_relative_path(val):
                        return f"python3 -m {args[1]}: path not allowed ({a})"
                    continue
                if "=" in a:
                    continue
                a2 = a.replace("\\", "/")
                if not _safe_relative_path(a) or not (a2.startswith(PYTEST_ROOTS) or a2 in PYTEST_BARE_ROOTS):
                    return f"python3 -m {args[1]}: path not allowed ({a})"
            return None
        if args[0].startswith("-"):
            return f"python with the option {args[0]} (not allowed)"
        if _script_path_allowed(args[0], cwd):
            return None
        return f"python: script outside tools/ ({args[0]})"

    if prog in ("bash", "sh"):
        if args and not args[0].startswith("-") and _script_path_allowed(args[0], cwd):
            return None
        return f"{base}: only a script under tools/ is allowed"

    if "/" in prog.replace("\\", "/") and _script_path_allowed(prog, cwd):
        return None

    if prog == "mkdir":
        targets = [a for a in args if a != "-p"]
        if targets and all(_safe_relative_path(a) and not _write_protected(a, cwd) for a in targets):
            return None
        return "mkdir: only a relative path inside the repository is allowed"

    if prog == "rm":
        targets = [a for a in args if not a.startswith("-")]
        if targets and all(_safe_relative_path(a) and a.replace("\\", "/").startswith("target/") for a in targets):
            return None
        return "rm: only paths under target/ are allowed"

    if in_wsl:
        if prog == "cd" and len(args) == 1:
            if _path_in_worktree(args[0], cwd):
                return None
            return f"cd outside the worktree: {args[0]}"
    elif prog in ("wsl", "wsl.exe"):
        return check_wsl(args, cwd)

    return f"program not allowed: {base}"


def check_wsl(args: List[str], cwd: Optional[str]) -> Optional[str]:
    i = 0
    while i < len(args) and args[i] == "--cd":
        if i + 1 >= len(args):
            return "wsl --cd without a folder"
        if not _path_in_worktree(args[i + 1], cwd):
            return f"wsl --cd outside the worktree: {args[i + 1]}"
        i += 2
    rest = args[i:]
    if len(rest) != 4 or rest[0] not in ("-e", "--exec") or rest[1] not in ("bash", "/bin/bash") \
            or rest[2] not in ("-c", "-lc"):
        return "wsl: only the form \"wsl -e bash -c '<command>'\" is allowed"
    return check_command(rest[3], cwd, in_wsl=True)


def check_command(command: str, cwd: Optional[str], in_wsl: bool = False) -> Optional[str]:
    """Return the reason for the denial, or None if the command is allowed."""
    for pattern in BLOCKED_OUTRIGHT:
        if pattern in command:
            return f"forbidden substitution or expansion ({pattern})"
    try:
        segments = split_command(command)
    except ValueError as e:
        return f"unreadable command ({e})"
    if not segments:
        return "empty command"
    for seg in segments:
        r = check_segment(seg, cwd, in_wsl)
        if r:
            return r
    return None


def main(argv: List[str]) -> None:
    evt = hook_common.read_event()
    cwd = evt.get("cwd")
    if hook_common.is_main_checkout(cwd):
        hook_common.permit()
    if "--powershell" in argv:
        hook_common.refuse("the PowerShell tool is reserved for the orchestrator; go through Bash and \"wsl -e bash -c\"")
    ti = evt.get("tool_input") or {}
    command = ti.get("command") if isinstance(ti, dict) else None
    if not isinstance(command, str):
        hook_common.refuse("event without a command")
    reason = check_command(command, cwd)
    if reason:
        hook_common.refuse(reason)
    hook_common.permit()


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except SystemExit:
        raise
    except BaseException as e:  # any internal error = denial
        hook_common.refuse(f"internal hook error ({e!r})")
