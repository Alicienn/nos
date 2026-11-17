"""URL and body templates with safe substitution (WP1122).

A template holds `{name}` variables, where `name` matches `[A-Za-z_][A-Za-z0-9_-]*`. There is no expression
engine: any other brace text is literal. A substituted value is never expanded again. In a URL a value is
percent-encoded; in a body it is replaced by its JSON encoding; in a header it must not hold a control
character. Faults are always `ValidationFailed` and never carry the value of a variable.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import quote

from nos_adapter.errors import ValidationFailed

DEFAULT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_EXPANSIONS = 1000
MAX_VALUE_DEPTH = 100
MASK = "***"

VARIABLE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_-]*)\}")
_STEP = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.-]*:)?[A-Za-z_][A-Za-z0-9_.-]*")
_KEY_NAME = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_.-]*:)?([A-Za-z_][A-Za-z0-9_-]*)")
_BARE_VALUE = re.compile(r"[^\]'\"\s]+")
_MAX_PATH = 4096


def exceeds_depth(value: Any, limit: int = MAX_VALUE_DEPTH) -> bool:
    """Return True when `value` holds more than `limit` levels of arrays or objects (iterative, cycle-safe)."""
    stack: list[tuple[Any, int]] = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if isinstance(current, dict):
            children: Any = current.values()
        elif isinstance(current, (list, tuple)):
            children = current
        else:
            continue
        if depth + 1 > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def _expand(
    template: str,
    resolve: Callable[[str], str],
    max_output_bytes: int,
    max_expansions: int,
) -> str:
    if not isinstance(template, str):
        raise ValidationFailed("template must be a string")
    matches = list(VARIABLE.finditer(template))
    if len(matches) > max_expansions:
        raise ValidationFailed(f"template has more than {max_expansions} variable expansions")
    parts: list[str] = []
    total = 0
    last = 0
    for match in matches:
        literal = template[last : match.start()]
        text = resolve(match.group(1))
        parts.append(literal)
        parts.append(text)
        total += len(literal) + len(text)
        if total > max_output_bytes:
            raise ValidationFailed(f"rendered text is larger than {max_output_bytes} bytes")
        last = match.end()
    parts.append(template[last:])
    return "".join(parts)


def _fit(text: str, max_output_bytes: int) -> str:
    try:
        size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValidationFailed("rendered text is not valid UTF-8") from None
    if size > max_output_bytes:
        raise ValidationFailed(f"rendered text is larger than {max_output_bytes} bytes")
    return text


def _lookup(variables: dict[str, Any], name: str) -> Any:
    if name not in variables:
        raise ValidationFailed(f"unknown variable {name!r}")
    return variables[name]


def _scalar_text(name: str, value: Any) -> str:
    """Text form of a scalar value, for a URL or a header."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return value
    raise ValidationFailed(f"variable {name!r} must be a string, number or boolean")


def _url_resolver(base_url: str, variables: dict[str, Any], secrets: set[str]) -> Callable[[str], str]:
    def resolve(name: str) -> str:
        if name == "base_url":
            return MASK if name in secrets else base_url
        text = _scalar_text(name, _lookup(variables, name))
        if name in secrets:
            return MASK
        try:
            return quote(text, safe="", encoding="utf-8", errors="strict")
        except UnicodeEncodeError:
            raise ValidationFailed(f"variable {name!r} is not valid UTF-8") from None

    return resolve


def _check_url(url: str) -> str:
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise ValidationFailed("rendered URL holds a space or a control character")
    return url


def render_url(
    template: str,
    base_url: str,
    variables: dict[str, Any],
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    max_expansions: int = DEFAULT_MAX_EXPANSIONS,
) -> str:
    """Substitute `{name}` variables, percent-encoding each value; reject unknown variables."""
    text = _expand(template, _url_resolver(base_url, variables, set()), max_output_bytes, max_expansions)
    return _check_url(_fit(text, max_output_bytes))


def render_url_masked(
    template: str,
    base_url: str,
    variables: dict[str, Any],
    secrets: set[str] | frozenset[str] | list[str],
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    max_expansions: int = DEFAULT_MAX_EXPANSIONS,
) -> str:
    """Like `render_url`, for display: each variable named in `secrets` is replaced by `***`."""
    resolve = _url_resolver(base_url, variables, set(secrets))
    return _fit(_expand(template, resolve, max_output_bytes, max_expansions), max_output_bytes)


def _json_text(name: str, value: Any) -> str:
    if exceeds_depth(value):
        raise ValidationFailed(f"variable {name!r} is nested more than {MAX_VALUE_DEPTH} levels")
    try:
        return json.dumps(value, ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise ValidationFailed(f"variable {name!r} cannot be encoded as JSON") from None


def _body_resolver(variables: dict[str, Any], secrets: set[str]) -> Callable[[str], str]:
    def resolve(name: str) -> str:
        if name == "base_url":
            raise ValidationFailed("unknown variable 'base_url' (it is a variable of URLs only)")
        value = _lookup(variables, name)
        return MASK if name in secrets else _json_text(name, value)

    return resolve


def render_body(
    template: str,
    variables: dict[str, Any],
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    max_expansions: int = DEFAULT_MAX_EXPANSIONS,
) -> bytes:
    """Substitute variables into a JSON body template and return the encoded body."""
    text = _fit(_expand(template, _body_resolver(variables, set()), max_output_bytes, max_expansions), max_output_bytes)
    return text.encode("utf-8")


def render_body_masked(
    template: str,
    variables: dict[str, Any],
    secrets: set[str] | frozenset[str] | list[str],
    *,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    max_expansions: int = DEFAULT_MAX_EXPANSIONS,
) -> str:
    """Like `render_body`, for display: a secret variable becomes `***` (the whole JSON value, no quotes)."""
    resolve = _body_resolver(variables, set(secrets))
    return _fit(_expand(template, resolve, max_output_bytes, max_expansions), max_output_bytes)


def render_header(
    template: str,
    variables: dict[str, Any],
    *,
    max_output_bytes: int = 8192,
    max_expansions: int = 16,
) -> str:
    """Substitute variables into a header value; a control character in the result is refused."""

    def resolve(name: str) -> str:
        if name == "base_url":
            raise ValidationFailed("unknown variable 'base_url' (it is a variable of URLs only)")
        return _scalar_text(name, _lookup(variables, name))

    text = _fit(_expand(template, resolve, max_output_bytes, max_expansions), max_output_bytes)
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise ValidationFailed("rendered header value holds a control character")
    return text


def parse_instance_path(path: str) -> list[tuple[str, dict[str, str]]]:
    """Split an RFC 7951 instance identifier into `(step name, {key leaf: key text})` pairs."""
    if not isinstance(path, str) or len(path) > _MAX_PATH or not path.startswith("/"):
        raise ValidationFailed("malformed instance identifier")
    length = len(path)
    pos = 1
    steps: list[tuple[str, dict[str, str]]] = []
    while True:
        step = _STEP.match(path, pos)
        if step is None:
            raise ValidationFailed(f"malformed instance identifier at offset {pos}")
        pos = step.end()
        keys: dict[str, str] = {}
        while pos < length and path[pos] == "[":
            name = _KEY_NAME.match(path, pos + 1)
            if name is None or name.end() >= length or path[name.end()] != "=":
                raise ValidationFailed(f"malformed key predicate at offset {pos}")
            pos = name.end() + 1
            if pos < length and path[pos] in "'\"":
                close = path.find(path[pos], pos + 1)
                if close < 0:
                    raise ValidationFailed(f"malformed key predicate at offset {pos}")
                value = path[pos + 1 : close]
                pos = close + 1
            else:
                bare = _BARE_VALUE.match(path, pos)
                if bare is None:
                    raise ValidationFailed(f"malformed key predicate at offset {pos}")
                value = bare.group(0)
                pos = bare.end()
            if pos >= length or path[pos] != "]":
                raise ValidationFailed(f"malformed key predicate at offset {pos}")
            pos += 1
            keys[name.group(1)] = value
        steps.append((step.group(0), keys))
        if pos == length:
            return steps
        if path[pos] != "/":
            raise ValidationFailed(f"malformed instance identifier at offset {pos}")
        pos += 1


def plain_path(steps: list[tuple[str, dict[str, str]]]) -> str:
    """Join the step names of `parse_instance_path` without predicates."""
    return "/" + "/".join(name for name, _keys in steps)


def key_variables(path: str) -> dict[str, str]:
    """Extract the list keys of an RFC 7951 instance identifier as template variables."""
    result: dict[str, str] = {}
    for _name, keys in parse_instance_path(path):
        result.update(keys)
    return result

