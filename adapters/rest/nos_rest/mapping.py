"""Load and validate the REST correspondence file (`mappings/*.yaml`) (WP1122)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Operation:
    """One HTTP operation of a resource: method, URL template, body template, pointers."""

    method: str
    url: str
    body: str = ""
    read_pointer: str = ""
    write_pointer: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    success_codes: list[int] = field(default_factory=lambda: [200])


@dataclass
class Resource:
    """A YANG path mapped to operations named `list`, `get`, `create`, `replace`, `update`, `delete`."""

    path: str
    operations: dict[str, Operation] = field(default_factory=dict)


@dataclass
class Pagination:
    """Paging style: `link_header`, `cursor` or `offset`."""

    style: str = ""
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class FingerprintSpec:
    """Where the fingerprint comes from: `etag`, `header`, `body_pointer` or `hash`."""

    source: str = "hash"
    options: dict[str, Any] = field(default_factory=dict)


@dataclass
class RestMapping:
    """The whole correspondence file."""

    auth: str = "none"
    resources: list[Resource] = field(default_factory=list)
    pagination: Pagination = field(default_factory=Pagination)
    fingerprint: FingerprintSpec = field(default_factory=FingerprintSpec)
    state: list[Resource] = field(default_factory=list)
    actions: list[Resource] = field(default_factory=list)
    notifications: dict[str, Any] = field(default_factory=dict)
    rollback: str = "inverse"


def load_mapping(path: str) -> RestMapping:
    """Read and validate the YAML file at `path`."""
    raise NotImplementedError("WP1122")


def validate_mapping(raw: dict[str, Any]) -> RestMapping:
    """Validate an already parsed mapping and return it typed."""
    raise NotImplementedError("WP1122")
