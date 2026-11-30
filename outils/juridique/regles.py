"""Generic publication-check rules.

Tracked policy intentionally describes only public repository properties. Machine-specific exclusions belong in local
Git configuration and may use the conventional ``.private`` root.
"""

from __future__ import annotations

from typing import NamedTuple, Tuple

WORD_THRESHOLD = 12
CONTENT_CHUNK = 1024 * 1024
CONTENT_PROBE = 64 * 1024
CONTENT_OVERLAP = 4096

# Optional local reference root. Its contents and provenance are machine-local.
SOURCE_DIRS: Tuple[str, ...] = (".private/reference",)
AUTHORIZATIONS_FILE = "outils/juridique/autorisations.txt"


class PathRule(NamedTuple):
    name: str
    patterns: Tuple[str, ...]
    reason: str
    requirement: str
    exempt: Tuple[str, ...] = ()


class ContentRule(NamedTuple):
    name: str
    regex: str
    reason: str
    requirement: str
    only: Tuple[str, ...] = ()
    exempt: Tuple[str, ...] = ()


PATH_RULES: Tuple[PathRule, ...] = (
    PathRule("path-local", (".private/**",), "machine-local path", "PUBLIC-1"),
    PathRule(
        "path-archive",
        (
            "**/*.jar", "**/*.class", "**/*.pyc", "**/*.fxs", "**/*.bin", "**/*.zip",
            "**/*.tar", "**/*.tar.gz", "**/*.tgz", "**/*.tar.xz", "**/*.iso", "**/*.qcow2",
        ),
        "opaque archive or generated binary requires explicit review",
        "PUBLIC-1",
    ),
    PathRule(
        "path-key",
        ("**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx"),
        "key or certificate container",
        "PUBLIC-2",
    ),
)

# Scanner sources and their tests contain textual signatures by construction.
CONTENT_EXCEPTIONS: Tuple[str, ...] = ("outils/juridique/**",)
NO_EXCEPTION_RULES: Tuple[str, ...] = ("private-key",)

CONTENT_RULES: Tuple[ContentRule, ...] = (
    ContentRule(
        "private-key",
        r"-----begin[a-z0-9 ]* private key-----[ \t]*(\r?\n|\\n|\\r)",
        "private key material",
        "PUBLIC-2",
    ),
    ContentRule(
        "decompilation-output",
        r"decompiled by|procyon decompiler|cfr decompiler|fernflower"
        r"|source code recreated from a \.class file|uncompyle6|decompyle3|jd-core",
        "generated decompiler output requires provenance review",
        "PUBLIC-1",
    ),
)
