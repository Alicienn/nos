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

WORD = re.compile(r"unsafe")
SAFETY = re.compile(r"safety\s*:", re.IGNORECASE)


def code_only(line: str) -> str:
    return line.split("//", 1)[0]


def check(folder: str, allowed: list) -> list:
    faults = []
    allowed_names = {pathlib.Path(p).name for p in allowed}
    for f in sorted(pathlib.Path(folder).rglob("*.rs")):
        lines = f.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if not WORD.search(code_only(line)):
                continue
            if f.name not in allowed_names:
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
