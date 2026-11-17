"""Turn SNMP walks into RFC 7951 JSON, following the map file (WP1115)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from nos_adapter import RejectedByDevice
from nos_snmp.mapping import Column, MapFile, Node, decode_index, to_json
from nos_snmp.snmp_client import SnmpSession, WalkBudget, parse_oid


def _plain(path: str) -> list[str]:
    """Path segments without list predicates and module prefixes, for comparisons."""
    cleaned = re.sub(r"\[[^\]]*\]", "", path)
    return [segment.split(":", 1)[-1] for segment in cleaned.strip("/").split("/") if segment]


def _wanted(node: Node, filter: list[str]) -> bool:
    if not filter:
        return True
    own = _plain(node.path)
    for item in filter:
        wanted = _plain(item)
        size = min(len(own), len(wanted))
        if own[:size] == wanted[:size]:
            return True
    return False


def _names(path: str, module: str) -> list[str]:
    """JSON names of a path: the first one is qualified by its module, the others are not."""
    segments = [segment for segment in path.strip("/").split("/") if segment]
    names = [segment.split(":", 1)[-1] for segment in segments]
    if segments:
        names[0] = segments[0] if ":" in segments[0] else f"{module}:{segments[0]}"
    return names


def _descend(data: dict[str, Any], names: list[str]) -> dict[str, Any]:
    for name in names:
        child = data.get(name)
        if not isinstance(child, dict):
            child = data[name] = {}
        data = child
    return data


def _selected(node: Node, want_state: bool) -> list[Column]:
    return [c for c in node.columns if c.state == want_state and not c.sensitive and c.access != "not-accessible"]


async def _read_scalars(session: SnmpSession, node: Node, columns: list[Column]) -> dict[str, Any]:
    found = await session.get([column.oid + ".0" for column in columns])
    values: dict[str, Any] = {}
    for column in columns:
        raw = found.get(column.oid + ".0")
        rendered = None if raw is None else to_json(column, raw)
        if rendered is not None:
            values[column.leaf] = rendered
    return values


async def _read_table(session: SnmpSession, node: Node, columns: list[Column], budget: WalkBudget) -> list[dict[str, Any]]:
    walks = await session.walk_many([column.oid for column in columns], budget)
    rows: dict[tuple[int, ...], dict[str, Any]] = {}
    for column, found in zip(columns, walks):
        prefix = len(parse_oid(column.oid))
        for oid, raw in found:
            rendered = to_json(column, raw)
            row = rows.setdefault(oid[prefix:], {})
            if rendered is not None:
                row[column.leaf] = rendered
    entries = []
    for arcs in sorted(rows):
        keys = decode_index(node, arcs)
        if keys is not None:
            entries.append({**keys, **{k: v for k, v in rows[arcs].items() if k not in keys}})
    return entries


async def _read(
    session: SnmpSession, mapping: MapFile, filter: list[str], want_state: bool, budget: WalkBudget | None
) -> dict[str, Any]:
    budget = budget or session.new_budget()
    data: dict[str, Any] = {}
    for node in mapping.nodes:
        columns = _selected(node, want_state)
        if not columns or not _wanted(node, filter):
            continue
        names = _names(node.path, mapping.yang_module)
        if node.kind == "scalars":
            values = await _read_scalars(session, node, columns)
            if values:
                _descend(data, names).update(values)
        else:
            entries = await _read_table(session, node, columns, budget)
            if entries:
                _descend(data, names[:-1])[names[-1]] = entries
    return data


async def read_config(
    session: SnmpSession, mapping: MapFile, filter: list[str], budget: WalkBudget | None = None
) -> dict[str, Any]:
    """Read read-write nodes; sensitive columns are omitted."""
    return await _read(session, mapping, filter, False, budget)


async def read_state(
    session: SnmpSession, mapping: MapFile, paths: list[str], budget: WalkBudget | None = None
) -> dict[str, Any]:
    """Read read-only (`config false`) nodes."""
    return await _read(session, mapping, paths, True, budget)


async def read_change_indicator(session: SnmpSession, oid: str) -> str:
    """Read the change-indicator object of the device, used as fingerprint (a SHA-256 digest of its value)."""
    found = await session.get([oid])
    value = found.get(oid)
    if value is None:
        raise RejectedByDevice("the change-indicator object does not exist on the device")
    material = f"{oid}|{value.kind}|{value.value!r}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()
