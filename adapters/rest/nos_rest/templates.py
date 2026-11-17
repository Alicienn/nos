"""URL and body templates with safe substitution (WP1122)."""

from __future__ import annotations

from typing import Any


def render_url(template: str, base_url: str, variables: dict[str, Any]) -> str:
    """Substitute `{name}` variables, percent-encoding each value; reject unknown variables."""
    raise NotImplementedError("WP1122")


def render_body(template: str, variables: dict[str, Any]) -> bytes:
    """Substitute variables into a JSON body template and return the encoded body."""
    raise NotImplementedError("WP1122")


def key_variables(path: str) -> dict[str, str]:
    """Extract the list keys of an RFC 7951 instance identifier as template variables."""
    raise NotImplementedError("WP1122")
