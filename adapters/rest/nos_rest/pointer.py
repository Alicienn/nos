"""JSON Pointer (RFC 6901) read and write helpers (WP1122).

Every refusal is a `ValidationFailed` whose message names the pointer and never a value of the document.
`set_pointer` and `remove_pointer` work on a deep copy and never create missing parents.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from nos_adapter.errors import ValidationFailed

_INDEX = re.compile(r"(?:0|[1-9][0-9]*)")
_SHOW_LIMIT = 120


def show_text(text: Any, limit: int = _SHOW_LIMIT) -> str:
    """Return `text` made safe for a short message: no control character, at most `limit` characters."""
    shown = text if isinstance(text, str) else repr(type(text).__name__)
    cleaned = "".join(c if c.isprintable() else "?" for c in shown[: limit + 1])
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def parse_pointer(pointer: str) -> list[str]:
    """Split a pointer into unescaped reference tokens (`~1` is `/`, `~0` is `~`)."""
    if not isinstance(pointer, str):
        raise ValidationFailed("JSON pointer must be a string")
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise ValidationFailed(f"JSON pointer {show_text(pointer)!r} must be empty or start with '/'")
    tokens = []
    for raw in pointer[1:].split("/"):
        if "~" in raw and re.search(r"~(?![01])", raw):
            raise ValidationFailed(f"JSON pointer {show_text(pointer)!r} has a bad '~' escape")
        tokens.append(raw.replace("~1", "/").replace("~0", "~"))
    return tokens


def _missing(pointer: str) -> ValidationFailed:
    return ValidationFailed(f"JSON pointer {show_text(pointer)!r}: no such value")


def _index(token: str, length: int, pointer: str) -> int:
    """Return the array index named by `token`, which must exist in an array of `length` elements."""
    if _INDEX.fullmatch(token) is None:
        raise _missing(pointer)
    index = int(token)
    if index >= length:
        raise _missing(pointer)
    return index


def _walk(document: Any, tokens: list[str], pointer: str) -> Any:
    current = document
    for token in tokens:
        if isinstance(current, dict):
            if token not in current:
                raise _missing(pointer)
            current = current[token]
        elif isinstance(current, list):
            current = current[_index(token, len(current), pointer)]
        else:
            raise _missing(pointer)
    return current


def _copy(document: Any, pointer: str) -> Any:
    try:
        return copy.deepcopy(document)
    except RecursionError:
        raise ValidationFailed(f"JSON pointer {show_text(pointer)!r}: document is nested too deeply") from None


def get_pointer(document: Any, pointer: str) -> Any:
    """Return the value at `pointer`; raise `ValidationFailed` when absent."""
    return _walk(document, parse_pointer(pointer), pointer)


def set_pointer(document: Any, pointer: str, value: Any) -> Any:
    """Return a copy of `document` with `value` set at `pointer`."""
    tokens = parse_pointer(pointer)
    if not tokens:
        return _copy(value, pointer)
    result = _copy(document, pointer)
    parent = _walk(result, tokens[:-1], pointer)
    last = tokens[-1]
    if isinstance(parent, dict):
        parent[last] = _copy(value, pointer)
    elif isinstance(parent, list):
        if last == "-":
            parent.append(_copy(value, pointer))
        else:
            parent[_index(last, len(parent), pointer)] = _copy(value, pointer)
    else:
        raise _missing(pointer)
    return result


def remove_pointer(document: Any, pointer: str) -> Any:
    """Return a copy of `document` without the member or element at `pointer`."""
    tokens = parse_pointer(pointer)
    if not tokens:
        raise ValidationFailed("JSON pointer '': the whole document cannot be removed")
    result = _copy(document, pointer)
    parent = _walk(result, tokens[:-1], pointer)
    last = tokens[-1]
    if isinstance(parent, dict):
        if last not in parent:
            raise _missing(pointer)
        del parent[last]
    elif isinstance(parent, list):
        del parent[_index(last, len(parent), pointer)]
    else:
        raise _missing(pointer)
    return result
