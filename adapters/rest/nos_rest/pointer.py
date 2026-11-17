"""JSON Pointer (RFC 6901) read and write helpers (WP1122)."""

from __future__ import annotations

from typing import Any


def parse_pointer(pointer: str) -> list[str]:
    """Split a pointer into unescaped reference tokens (`~1` is `/`, `~0` is `~`)."""
    raise NotImplementedError("WP1122")


def get_pointer(document: Any, pointer: str) -> Any:
    """Return the value at `pointer`; raise `ValidationFailed` when absent."""
    raise NotImplementedError("WP1122")


def set_pointer(document: Any, pointer: str, value: Any) -> Any:
    """Return a copy of `document` with `value` set at `pointer`."""
    raise NotImplementedError("WP1122")
