#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Reading and writing of the card headers (format FIXED by WP005).

A header is a block between two ``---`` lines at the top of the file, one key per line
(``key: value``). Values: quoted text, integer, or inline list ``[a, b]``.

Fields of an RFC card: ``source``, ``version_doc``, ``section``, ``titre``, ``pages``
(``[first, last]``), and ``rfc`` (number).
"""

from __future__ import annotations

import json
import re

REQUIRED_FIELDS = ("source", "version_doc", "section", "titre", "pages")
CANONICAL_ORDER = ("source", "version_doc", "rfc", "section", "titre", "pages")

_RE_INTEGER = re.compile(r"^-?\d+$")
_RE_BARE = re.compile(r"^[A-Za-z][A-Za-z0-9_.:/\-]*$")


# --------------------------------------------------------------------------- values


def _split_list(inside: str) -> list[str]:
    """Split the inside of an inline list on the commas outside quotes."""
    elements: list[str] = []
    current: list[str] = []
    in_quotes = False
    escaped = False
    for char in inside:
        if in_quotes:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quotes = False
        elif char == '"':
            in_quotes = True
            current.append(char)
        elif char == ",":
            elements.append("".join(current))
            current = []
        else:
            current.append(char)
    rest = "".join(current)
    if rest.strip() or elements:
        elements.append(rest)
    return [e for e in elements if e.strip()]


def read_value(raw: str):
    """Interpret a header value: text, integer or list."""
    text = raw.strip()
    if text.startswith("[") and text.endswith("]"):
        return [read_value(element) for element in _split_list(text[1:-1])]
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        try:
            return json.loads(text)
        except ValueError:
            return text[1:-1]
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1]
    if _RE_INTEGER.match(text):
        return int(text)
    return text


def _write_scalar(value, in_list: bool) -> str:
    if isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    text = str(value)
    if in_list and _RE_BARE.match(text):
        return text
    return json.dumps(text, ensure_ascii=False)


def write_value(value) -> str:
    """Serialize a header value (inverse of :func:`read_value`)."""
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_write_scalar(v, True) for v in value) + "]"
    return _write_scalar(value, False)


# --------------------------------------------------------------------------- block


def read(text: str) -> tuple[dict | None, str]:
    """Split a file into ``(fields, body)``.

    ``fields`` is ``None`` if the file does not start with a ``---`` block. The body is the text
    that follows the closing line, as is (byte for byte).
    """
    lines = text.split("\n")
    if not lines or lines[0].rstrip("\r") != "---":
        return None, text
    fields: dict = {}
    position = len(lines[0]) + 1
    for idx in range(1, len(lines)):
        line = lines[idx]
        next_position = position + len(line) + 1
        if line.rstrip("\r") == "---":
            return fields, text[next_position:]
        cleaned = line.rstrip("\r")
        if cleaned.strip() and not cleaned.lstrip().startswith("#") and ":" in cleaned:
            key, _, value = cleaned.partition(":")
            fields[key.strip()] = read_value(value)
        position = next_position
    return None, text


def write(fields: dict, body: str = "") -> str:
    """Build ``---``, the fields (in dictionary order), ``---`` and then the body."""
    lines = ["---"]
    for key, value in fields.items():
        lines.append(f"{key}: {write_value(value)}")
    lines.append("---")
    return "\n".join(lines) + "\n" + body


def order_fields(fields: dict) -> dict:
    """Put the FIXED fields in canonical order, then the others in their original order."""
    result = {key: fields[key] for key in CANONICAL_ORDER if key in fields}
    for key, value in fields.items():
        if key not in result:
            result[key] = value
    return result


def validate(fields: dict, rfc: bool = False) -> list[str]:
    """List the defects of a header (empty = valid). Looks at neither the manifest nor the bounds."""
    errors: list[str] = []
    required = list(REQUIRED_FIELDS) + (["rfc"] if rfc else [])
    for key in required:
        if key not in fields:
            errors.append(f"missing field: {key}")
    pages = fields.get("pages")
    if "pages" in fields:
        if not (isinstance(pages, list) and len(pages) == 2
                and all(isinstance(p, int) and not isinstance(p, bool) for p in pages)):
            errors.append("pages must be [first, last] (two integers)")
        elif pages[0] < 1 or pages[1] < pages[0]:
            errors.append(f"inconsistent pages: {pages}")
    for key in ("source", "version_doc", "section", "titre"):
        if key in fields and (not isinstance(fields[key], str) or not fields[key].strip()):
            errors.append(f"{key} must be a non-empty text")
    return errors
