"""Load and validate the `*.map.json` correspondence file (WP1115)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Column:
    """One column of a table, or one scalar."""

    leaf: str
    oid: str
    smi_type: str
    access: str = "read-only"
    sensitive: bool = False
    state: bool = False
    enum: dict[str, int] = field(default_factory=dict)


@dataclass
class Node:
    """A scalar group (`kind="scalars"`) or a table (`kind="table"`) mapped to a YANG path."""

    path: str
    kind: str
    oid: str
    columns: list[Column] = field(default_factory=list)
    index: list[str] = field(default_factory=list)
    rowstatus: str = ""
    state: bool = False


@dataclass
class TrapMap:
    """A notification mapped from a trap OID."""

    name: str
    oid: str
    severity: str = "indeterminate"
    kind: str = "event"
    payload: list[str] = field(default_factory=list)


@dataclass
class MapFile:
    """The whole map file."""

    mib: str
    yang_module: str
    nodes: list[Node] = field(default_factory=list)
    traps: list[TrapMap] = field(default_factory=list)


def load_map(path: str) -> MapFile:
    """Read and validate the JSON map file at `path`."""
    raise NotImplementedError("WP1115")


def validate_map(raw: dict) -> MapFile:
    """Validate an already parsed map and return it typed."""
    raise NotImplementedError("WP1115")
