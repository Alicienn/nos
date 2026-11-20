"""Check the `unsafe` of a crate: confined to the allowed files, and every block justified.

Usage: surete_unsafe.py <src folder> <allowed file> [<allowed file> ...]

- Code 1 if a `.rs` file of the folder, other than the allowed files, contains the word `unsafe` (outside comments).
- Code 1 if, in an allowed file, a code line containing `unsafe` is not preceded (within the 5 lines
  above) by a `// SAFETY:` comment (the keyword is matched case-insensitively, so `// Safety:` is accepted too).
- Code 0 otherwise. Written by the orchestrator (CATALOGUE §6 point 33, libyang binding of `nos-yang`).
"""

import pathlib
import re
import sys

WORD = re.compile(r"\bunsafe\b")
SAFETY = re.compile(r"\bsafety\s*:", re.IGNORECASE)


def code_lines(text: str) -> list:
    """Source text with comments and the CONTENT of string/char literals blanked, one entry per line.

    Handles `//` and nested `/* */` comments, "..." strings (escapes, multi-line), raw strings `r#"..."#`
    and char literals (told apart from lifetimes), so a `//` inside a string no longer hides an `unsafe`,
    and an `unsafe` inside a string or comment is not code.
    """
    out = []
    cur = []
    i, n = 0, len(text)
    block = 0

    def put(ch: str) -> None:
        nonlocal cur
        if ch == "\n":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)

    while i < n:
        c = text[i]
        two = text[i:i + 2]
        if block:
            if two == "/*":
                block += 1
                i += 2
            elif two == "*/":
                block -= 1
                i += 2
            else:
                if c == "\n":
                    put("\n")
                i += 1
            continue
        if two == "//":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if two == "/*":
            block = 1
            i += 2
            continue
        m = re.compile(r'b?r(#*)"').match(text, i) if c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")) else None
        if m:
            end = '"' + m.group(1)
            j = text.find(end, m.end())
            j = n if j < 0 else j + len(end)
            for ch in text[i:j]:
                if ch == "\n":
                    put("\n")
            cur.append('""')
            i = j
            continue
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "\\":
                    if j + 1 < n and text[j + 1] == "\n":
                        put("\n")
                    j += 1
                elif text[j] == "\n":
                    put("\n")
                j += 1
            cur.append('""')
            i = j + 1
            continue
        if c == "'":
            m = re.compile(r"'(\\.[^']*|[^\\'\n])'").match(text, i)
            if m:
                cur.append("''")
                i = m.end()
                continue
        put(c)
        i += 1
    out.append("".join(cur))
    return out


def check(folder: str, allowed: list) -> list:
    faults = []
    allowed_paths = {pathlib.Path(p).resolve() for p in allowed}
    for f in sorted(pathlib.Path(folder).rglob("*.rs")):
        text = f.read_text(encoding="utf-8")
        lines = text.splitlines()
        code = code_lines(text)
        for i, line in enumerate(code):
            if not WORD.search(line):
                continue
            # The full path must be allowed: a same-named file elsewhere (other crate or subfolder) is not.
            if f.resolve() not in allowed_paths:
                faults.append(f"{f}:{i + 1}: unsafe outside the binding file")
                continue
            before = lines[max(0, i - 5):i + 1]
            if not any(SAFETY.search(a) for a in before):
                faults.append(f"{f}:{i + 1}: unsafe without a `// SAFETY:` comment")
    return faults

def main(argv: list) -> int:
    if len(argv) < 2:
        print("usage: surete_unsafe.py <src folder> <allowed file> [...]", file=sys.stderr)
        return 2
    faults = check(argv[0], argv[1:])
    for x in faults:
        print(x)
    print("unsafe: compliant" if not faults else f"unsafe: {len(faults)} fault(s)")
    return 1 if faults else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
