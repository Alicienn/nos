"""Plan, apply and undo SNMP SET operations from changes (WP1117).

A change is an RFC 7951 path and a JSON value. `plan_changes` checks it against the map file and the YANG module
(access, type, range, length, enumeration), reads the current values of the touched objects and builds one `Varbind`
per object to write. `apply_plan` sends the SETs, `max_varbinds_per_pdu` at a time; when a later PDU fails, the PDUs
already applied are written back. The revert token holds the previous values, so `undo_plan` needs no state.

No value is ever put in a message, a log or a `repr`: only the YANG leaf names and the instance OIDs are named.
A sensitive object is never read, and shown as `***` in the plan.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from nos_adapter import (
    AdapterFault,
    Change,
    ChangeOp,
    Conflict,
    FaultEffect,
    NativeStep,
    RejectedByDevice,
    Timeout,
    ValidationFailed,
)
from nos_snmp.mapping import Column, MapFile, Node, Stmt, YangLoader, YangModule, to_json
from nos_snmp.snmp_client import (
    OID_TEXT_RE,
    PDU_RESPONSE,
    T_IPADDRESS,
    T_OCTETS,
    T_SEQUENCE,
    BerError,
    Reply,
    SnmpSession,
    SnmpValue,
    _integer,
    _oid,
    _tlv,
    decode_message,
    oid_text,
    parse_oid,
)

PDU_SET = 0xA3
MAX_BODY_BYTES = 65536
MAX_TOKEN_BYTES = 4 * 1024 * 1024
MAX_UNDO = 100000
MAX_SHOWN = 120

ROW_ACTIVE, ROW_CREATE_AND_GO, ROW_CREATE_AND_WAIT, ROW_DESTROY = 1, 4, 5, 6
WRITABLE_ACCESS = ("read-write", "read-create")

# wire kind -> BER tag of the value (integers and octet strings are built separately)
UNSIGNED_TAGS = {"counter32": 0x41, "gauge32": 0x42, "timeticks": 0x43}
UNSIGNED_BY_SMI = {"Unsigned32": "gauge32", "Gauge32": "gauge32", "Counter32": "counter32", "TimeTicks": "timeticks"}
KINDS = ("integer", "octets", "ipaddress", "oid") + tuple(UNSIGNED_TAGS)
INT_BOUNDS = {
    "int8": (-(2**7), 2**7 - 1), "int16": (-(2**15), 2**15 - 1), "int32": (-(2**31), 2**31 - 1),
    "int64": (-(2**63), 2**63 - 1), "uint8": (0, 2**8 - 1), "uint16": (0, 2**16 - 1),
    "uint32": (0, 2**32 - 1), "uint64": (0, 2**64 - 1),
}
STATUS_NAMES = {
    1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess", 7: "wrongType",
    8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue", 11: "noCreation", 12: "inconsistentValue",
    13: "resourceUnavailable", 14: "commitFailed", 15: "undoFailed", 16: "authorizationError", 17: "notWritable",
    18: "inconsistentName",
}

_PRED = re.compile(r"""\[\s*([A-Za-z0-9_.:-]+)\s*=\s*(?:'([^']*)'|"([^"]*)"|([^\]]*?))\s*\]""")
_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_HINT = re.compile(r"(\*?)([0-9]+)([doxat])(?:([^0-9*])([^0-9*])?)?")


# ----- data -------------------------------------------------------------------------------------------


@dataclass
class Varbind:
    """One object to write. `undo` is what writes it back; `covered` is false when nothing can restore it."""

    oid: str
    kind: str
    value: Any = field(repr=False)
    leaf: str = ""
    shown: str = field(default="", repr=False)
    sensitive: bool = False
    alone: bool = False
    covered: bool = True
    undo: list["Varbind"] = field(default_factory=list, repr=False)


@dataclass
class SetPlan:
    """What `prepare` found: the varbinds to write and the values read before (`baseline`, absent = None)."""

    varbinds: list[Varbind] = field(default_factory=list)
    baseline: dict[str, SnmpValue | None] = field(default_factory=dict)
    steps: list[NativeStep] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class _Limits:
    ranges: list[tuple[int | None, int | None]] | None = None
    lengths: list[tuple[int | None, int | None]] | None = None
    base: str = ""


@dataclass
class _Target:
    model: MapFile
    node: Node
    keys: dict[str, str]
    leaf: str | None
    column: Column | None


@dataclass
class _Intent:
    op: str  # "set", "create" or "delete"
    node: Node
    arcs: tuple[int, ...]
    writes: list[tuple[Column, str, Any]]
    status: Column | None = None
    required: bool = True


def _bad(leaf: str, reason: str) -> ValidationFailed:
    return ValidationFailed(f"{leaf}: {reason}")


# ----- paths ------------------------------------------------------------------------------------------


def _split_path(path: str) -> list[tuple[str, str, dict[str, str]]]:
    """Split an instance identifier into `(module prefix, name, {key: text})` segments."""
    parts: list[str] = []
    current: list[str] = []
    depth, quote = 0, ""
    for ch in path:
        if quote:
            quote = "" if ch == quote else quote
        elif depth and ch in "'\"":
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth = max(0, depth - 1)
        elif ch == "/" and depth == 0:
            parts.append("".join(current))
            current = []
            continue
        current.append(ch)
    parts.append("".join(current))
    segments = []
    for part in parts:
        if not part:
            continue
        head, _, rest = part.partition("[")
        prefix, _, name = head.rpartition(":")
        if not _NAME.match(name):
            raise ValidationFailed("the path of a change is not an instance identifier")
        keys = {}
        for match in _PRED.finditer("[" + rest if rest else ""):
            key = match.group(1).rpartition(":")[2]
            keys[key] = next(group for group in match.groups()[1:] if group is not None)
        segments.append((prefix, name, keys))
    if not segments:
        raise ValidationFailed("the path of a change is empty")
    return segments


def _plain(path: str) -> list[str]:
    return [segment.split(":", 1)[-1] for segment in path.strip("/").split("/") if segment]


# ----- YANG restrictions ------------------------------------------------------------------------------


def _parse_ranges(text: str) -> list[tuple[int | None, int | None]] | None:
    out: list[tuple[int | None, int | None]] = []
    for part in text.split("|"):
        low, _, high = part.strip().partition("..")
        high = high or low
        try:
            out.append((None if low.strip() == "min" else int(low), None if high.strip() == "max" else int(high)))
        except ValueError:
            return None
    return out


def _restriction(loader: YangLoader, module: YangModule, stmt: Stmt, keyword: str) -> str | None:
    """The first `range` or `length` found on a type or on the typedefs it comes from."""
    for _ in range(16):
        found = stmt.child(keyword)
        if found is not None:
            return found.arg
        prefix, _, local = stmt.arg.rpartition(":")
        target = loader.get(module.imports.get(prefix)) if prefix else module
        definition = target.typedefs.get(local) if target is not None else None
        inner = definition.child("type") if definition is not None else None
        if target is None or inner is None:
            return None
        module, stmt = target, inner
    return None


def _limits_for(loader: YangLoader | None, mapping: MapFile, column: Column) -> _Limits:
    module = loader.get(mapping.yang_module) if loader is not None else None
    stmt = module.leaves.get(column.oid) if module is not None else None
    if loader is None or module is None or stmt is None:
        return _Limits()
    ranges, lengths = _restriction(loader, module, stmt, "range"), _restriction(loader, module, stmt, "length")
    return _Limits(
        _parse_ranges(ranges) if ranges else None, _parse_ranges(lengths) if lengths else None,
        loader.resolve(module, stmt)[0],
    )


def _inside(number: int, ranges: list[tuple[int | None, int | None]]) -> bool:
    return any((low is None or number >= low) and (high is None or number <= high) for low, high in ranges)


# ----- values -----------------------------------------------------------------------------------------


def parse_with_hint(hint: str, text: str) -> bytes | None:
    """Invert an RFC 2579 display hint: bytes that the hint renders as `text`; None when it does not fit."""
    specs = []
    pos = 0
    while pos < len(hint):
        match = _HINT.match(hint, pos)
        if match is None:
            return None
        star, length, fmt, sep, _term = match.groups(default="")
        if star:
            return None
        specs.append((int(length), fmt, sep))
        pos = match.end()
    if not specs:
        return None
    out = bytearray()
    pos, number = 0, 0
    try:
        while pos < len(text):
            length, fmt, sep = specs[min(number, len(specs) - 1)]
            number += 1
            if fmt in "at" and not sep:
                chunk, pos = text[pos : pos + length], pos + length
                out += chunk.encode("utf-8")
            else:
                stop = text.find(sep, pos) if sep else pos + (2 * length if fmt == "x" else len(text))
                stop = len(text) if stop < 0 else stop
                token, pos = text[pos:stop], stop + len(sep)
                if fmt == "x":
                    out += bytes.fromhex(token)
                elif fmt in "do":
                    out += int(token, 8 if fmt == "o" else 10).to_bytes(length, "big")
                else:
                    out += token.encode("utf-8")
            if len(out) > MAX_BODY_BYTES:
                return None
    except (ValueError, OverflowError):
        return None
    return bytes(out)


def _bits(column: Column, raw: Any) -> bytes:
    if not isinstance(raw, str):
        raise _bad(column.leaf, "must be a string of bit names")
    positions = {name: number for number, name in column.bits.items()}
    chosen = set()
    for name in raw.split():
        if name not in positions:
            raise _bad(column.leaf, "holds a name that is not one of its bits")
        chosen.add(positions[name])
    data = bytearray((max(chosen) // 8 + 1) if chosen else 0)
    for number in chosen:
        data[number // 8] |= 0x80 >> (number % 8)
    return bytes(data)


def _convert(column: Column, raw: Any, limits: _Limits) -> tuple[str, Any]:
    """Turn the JSON value of a leaf into `(wire kind, value)`; raise `ValidationFailed` (the value is never quoted)."""
    leaf, family = column.leaf, column.family
    if family == "bool":
        if not isinstance(raw, bool):
            raise _bad(leaf, "must be true or false")
        return "integer", 1 if raw else 2
    if family == "int" or (not family and column.enum):
        if column.enum:
            if not isinstance(raw, str) or raw not in column.enum:
                raise _bad(leaf, "is not one of the enumeration names")
            number = column.enum[raw]
        elif type(raw) is int:
            number = raw
        else:
            raise _bad(leaf, "must be an integer")
        kind = UNSIGNED_BY_SMI.get(column.smi_type, "integer")
        low, high = (0, 2**32 - 1) if kind != "integer" else (-(2**31), 2**31 - 1)
        if not low <= number <= high:
            raise _bad(leaf, "is out of the range of its SMI type")
        bounds = INT_BOUNDS.get(limits.base)
        if not column.enum and ((bounds and not bounds[0] <= number <= bounds[1]) or
                                (limits.ranges is not None and not _inside(number, limits.ranges))):
            raise _bad(leaf, "is outside the range of the YANG type")
        return kind, number
    if family in ("octets", "binary", "bits"):
        if family == "bits":
            data = _bits(column, raw)
        elif not isinstance(raw, str):
            raise _bad(leaf, "must be a string")
        elif family == "binary":
            try:
                data = base64.b64decode(raw, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise _bad(leaf, "is not valid base64") from exc
        elif column.hint:
            parsed = parse_with_hint(column.hint, raw)
            if parsed is None:
                raise _bad(leaf, "does not follow its display hint")
            data = parsed
        else:
            data = raw.encode("utf-8", "replace")
        if len(data) > MAX_BODY_BYTES or (limits.lengths is not None and not _inside(len(data), limits.lengths)):
            raise _bad(leaf, "has a length that is not allowed")
        return "octets", data
    if family == "ip":
        if not isinstance(raw, str):
            raise _bad(leaf, "is not an IPv4 address")
        try:
            return "ipaddress", str(ipaddress.IPv4Address(raw))
        except ValueError:
            raise _bad(leaf, "is not an IPv4 address") from None
    if family == "oid":
        try:
            if not isinstance(raw, str):
                raise ValidationFailed("")
            return "oid", oid_text(parse_oid(raw))
        except ValidationFailed:
            raise _bad(leaf, "is not an object identifier") from None
    raise _bad(leaf, "has a type that cannot be written")


def _encode_value(kind: str, value: Any) -> bytes:
    if kind == "integer":
        return _integer(value)
    if kind in UNSIGNED_TAGS:
        return _tlv(UNSIGNED_TAGS[kind], value.to_bytes((value.bit_length() + 8) // 8, "big"))
    if kind == "octets":
        return _tlv(T_OCTETS, bytes(value))
    if kind == "ipaddress":
        return _tlv(T_IPADDRESS, bytes(int(part) for part in value.split(".")))
    return _oid(parse_oid(value))


def _from_snmp(value: SnmpValue | None) -> tuple[str, Any] | None:
    """The `(kind, value)` that writes back what was read; None when it cannot be written."""
    if value is None:
        return None
    if value.kind in ("integer", "counter32", "gauge32", "timeticks"):
        return value.kind, value.value
    if value.kind in ("octets", "opaque"):
        return "octets", bytes(value.value)
    if value.kind == "ipaddress":
        return "ipaddress", value.value
    if value.kind == "oid":
        return "oid", oid_text(value.value)
    return None


def _show(column: Column, kind: str, value: Any) -> str:
    if column.sensitive:
        return "***"
    rendered = to_json(column, SnmpValue(kind, parse_oid(value) if kind == "oid" else value))
    if rendered is None:
        rendered = value.hex() if isinstance(value, bytes) else value
    text = str(rendered)
    if column.enum and kind == "integer" and not isinstance(rendered, int):
        text = f"{value} ({text})"
    return text if len(text) <= MAX_SHOWN else text[: MAX_SHOWN - 3] + "..."


def _key_arcs(node: Node, columns: dict[str, Column], keys: dict[str, str]) -> tuple[int, ...]:
    """The instance arcs of a row, from the key predicates of its path."""
    arcs: list[int] = []
    for name in node.index:
        raw = keys.get(name)
        if raw is None:
            raise ValidationFailed(f"the path of a row of {node.path.rpartition('/')[2]} must give the key {name}")
        column = columns.get(name) or Column(leaf=name, oid="1.3", smi_type="Integer32", family="int")
        number_like = column.family in ("int", "bool") and not column.enum
        try:
            json_value: Any = int(raw) if number_like else raw
        except ValueError:
            raise _bad(name, "must be an integer") from None
        kind, value = _convert(column, json_value, _Limits())
        if kind == "octets":
            arcs += [len(value), *value]
        elif kind == "oid":
            parts = parse_oid(value)
            arcs += [len(parts), *parts]
        elif kind == "ipaddress":
            arcs += [int(part) for part in value.split(".")]
        elif value < 0:
            raise _bad(name, "must not be negative")
        else:
            arcs.append(value)
    if len(arcs) > 100:
        raise ValidationFailed("the key of a row is too long")
    return tuple(arcs)


def _instance(column_oid: str, arcs: tuple[int, ...]) -> str:
    return column_oid + "." + ".".join(str(arc) for arc in arcs)


# ----- the plan ---------------------------------------------------------------------------------------


class _Builder:
    def __init__(self, models: list[MapFile], loader: YangLoader | None, row_creation: str) -> None:
        self.models = models
        self.loader = loader
        self.row_creation = row_creation
        self.intents: list[_Intent] = []

    # phase 1: read the changes, nothing is sent

    def _locate(self, path: str) -> _Target:
        segments = _split_path(path)
        names = [name for _, name, _ in segments]
        for model in self.models:
            if segments[0][0] and segments[0][0] != model.yang_module:
                continue
            for node in model.nodes:
                base = _plain(node.path)
                if names[: len(base)] != base or len(names) > len(base) + 1:
                    continue
                if len(names) == len(base):
                    return _Target(model, node, segments[len(base) - 1][2], None, None)
                column = next((c for c in node.columns if c.leaf == names[-1]), None)
                if column is not None:
                    return _Target(model, node, segments[len(base) - 1][2], column.leaf, column)
        raise ValidationFailed("no mapped object at " + "/".join(names))

    def _writable(self, target: _Target, column: Column) -> None:
        if column.access not in WRITABLE_ACCESS or column.state:
            raise _bad(column.leaf, "is not writable")

    def _write(self, target: _Target, column: Column, raw: Any) -> tuple[Column, str, Any]:
        self._writable(target, column)
        kind, value = _convert(column, raw, _limits_for(self.loader, target.model, column))
        return column, kind, value

    def _body(self, change: Change) -> Any:
        if len(change.value_json) > MAX_BODY_BYTES:
            raise ValidationFailed("the value of a change is too large")
        try:
            return json.loads(change.value_json)
        except ValueError:
            raise ValidationFailed("the value of a change is not valid JSON") from None

    def _writes_from_body(self, target: _Target, body: Any, arcs: tuple[int, ...]) -> list[tuple[Column, str, Any]]:
        if not isinstance(body, dict):
            raise ValidationFailed("the value of a change on a list entry or a container must be a JSON object")
        node = target.node
        columns = {c.leaf: c for c in node.columns}
        writes = []
        for name, raw in body.items():
            leaf = name.rpartition(":")[2]
            column = columns.get(leaf)
            if column is None:
                raise ValidationFailed(f"{leaf}: unknown leaf")
            if leaf in node.index:
                key = _key_arcs(node, columns, {leaf: str(raw) if not isinstance(raw, bool) else ""})
                if len(node.index) == 1 and key != arcs:
                    raise ValidationFailed(f"{leaf}: the key in the value differs from the key in the path")
                continue
            if column.oid == node.rowstatus:
                raise _bad(leaf, "is the row status; it is managed by the adapter")
            writes.append(self._write(target, column, raw))
        return writes

    def add(self, change: Change) -> None:
        target = self._locate(change.path)
        node, op = target.node, change.op
        columns = {c.leaf: c for c in node.columns}
        arcs = (0,) if node.kind == "scalars" else _key_arcs(node, columns, target.keys)
        if target.column is not None:
            if op not in (ChangeOp.MERGE, ChangeOp.REPLACE, ChangeOp.CREATE):
                raise _bad(target.column.leaf, "cannot be removed: SNMP has no way to unset an object")
            write = self._write(target, target.column, self._body(change))
            self.intents.append(_Intent("set", node, arcs, [write]))
            return
        if node.kind == "scalars":
            if op not in (ChangeOp.MERGE, ChangeOp.REPLACE):
                raise ValidationFailed("a group of scalar objects can only be merged")
            self.intents.append(_Intent("set", node, arcs, self._writes_from_body(target, self._body(change), arcs)))
            return
        status = next((c for c in node.columns if c.oid == node.rowstatus), None) if node.rowstatus else None
        if op in (ChangeOp.MERGE, ChangeOp.REPLACE):
            self.intents.append(_Intent("set", node, arcs, self._writes_from_body(target, self._body(change), arcs)))
        elif op == ChangeOp.CREATE and status is not None:
            self.intents.append(
                _Intent("create", node, arcs, self._writes_from_body(target, self._body(change), arcs), status)
            )
        elif op in (ChangeOp.DELETE, ChangeOp.REMOVE) and status is not None:
            self.intents.append(_Intent("delete", node, arcs, [], status, op == ChangeOp.DELETE))
        else:
            raise ValidationFailed(f"the table {node.path.rpartition('/')[2]} has no row status: rows cannot be created or deleted")

    # phase 2: what has to be read

    @staticmethod
    def _readable(node: Node, status: Column | None) -> list[Column]:
        return [
            c for c in node.columns
            if c.access in WRITABLE_ACCESS and not c.state and not c.sensitive
            and c.leaf not in node.index and (status is None or c.oid != status.oid)
        ]

    def wanted(self) -> list[str]:
        oids: dict[str, None] = {}
        for intent in self.intents:
            if intent.op == "set":
                for column, _kind, _value in intent.writes:
                    if not column.sensitive:
                        oids[_instance(column.oid, intent.arcs)] = None
            else:
                assert intent.status is not None
                oids[_instance(intent.status.oid, intent.arcs)] = None
                if intent.op == "delete":
                    for column in self._readable(intent.node, intent.status):
                        oids[_instance(column.oid, intent.arcs)] = None
        return list(oids)

    # phase 3: the varbinds

    def _varbind(self, intent: _Intent, column: Column, kind: str, value: Any, **extra: Any) -> Varbind:
        return Varbind(
            _instance(column.oid, intent.arcs), kind, value, column.leaf, _show(column, kind, value),
            column.sensitive, **extra,
        )

    def _row(
        self, intent: _Intent, columns: list[tuple[Column, str, Any]], undo_status: list[Varbind]
    ) -> list[Varbind]:
        """Varbinds that create a row: `createAndGo` with the columns, or `createAndWait`, columns, `active`."""
        status = intent.status
        assert status is not None
        make = lambda number: self._varbind(intent, status, "integer", number)  # noqa: E731
        cells = [self._varbind(intent, c, k, v, covered=True) for c, k, v in columns]
        if self.row_creation == "create_and_wait":
            first, last = make(ROW_CREATE_AND_WAIT), make(ROW_ACTIVE)
            first.undo, last.alone = undo_status, True
            return [first, *cells, last]
        last = make(ROW_CREATE_AND_GO)
        last.undo = undo_status
        return [*cells, last]

    def build(self, previous: dict[str, SnmpValue]) -> tuple[list[Varbind], list[str]]:
        out: list[Varbind] = []
        warnings: list[str] = []
        for intent in self.intents:
            if intent.op == "set":
                for column, kind, value in intent.writes:
                    vb = self._varbind(intent, column, kind, value)
                    old = _from_snmp(previous.get(vb.oid)) if not column.sensitive else None
                    if old is None:
                        vb.covered = False
                        warnings.append(f"the previous value of {column.leaf} is not known and cannot be restored")
                    else:
                        vb.undo = [self._varbind(intent, column, *old)]
                    out.append(vb)
            elif intent.op == "create":
                assert intent.status is not None
                if _instance(intent.status.oid, intent.arcs) in previous:
                    raise ValidationFailed(f"{intent.status.leaf}: the row already exists")
                destroy = [self._varbind(intent, intent.status, "integer", ROW_DESTROY)]
                out += self._row(intent, intent.writes, destroy)
            else:
                assert intent.status is not None
                saved = [
                    (c, *old) for c in self._readable(intent.node, intent.status)
                    if (old := _from_snmp(previous.get(_instance(c.oid, intent.arcs)))) is not None
                ]
                if _instance(intent.status.oid, intent.arcs) not in previous and not saved:
                    if intent.required:
                        raise ValidationFailed(f"{intent.status.leaf}: the row to delete does not exist")
                    continue
                if any(c.sensitive for c in intent.node.columns):
                    warnings.append("the sensitive columns of a deleted row are not restored by a revert")
                vb = self._varbind(intent, intent.status, "integer", ROW_DESTROY, alone=True)
                vb.undo = self._row(intent, saved, [])  # type: ignore[arg-type]
                out.append(vb)
        return out, warnings


async def plan_changes(
    session: SnmpSession, models: list[MapFile], changes: list[Change], row_creation: str,
    loader: YangLoader | None = None,
) -> SetPlan:
    """Validate the changes, read previous values and build the plan; no SET is sent."""
    builder = _Builder(models, loader, row_creation)
    for change in changes:
        builder.add(change)
    watched = builder.wanted()
    previous = await session.get(watched) if watched else {}
    varbinds, warnings = builder.build(previous)
    steps = [NativeStep(f"SET {vb.oid} = {vb.shown}", vb.sensitive) for vb in varbinds]
    return SetPlan(varbinds, {oid: previous.get(oid) for oid in watched}, steps, list(dict.fromkeys(warnings)))


# ----- sending ----------------------------------------------------------------------------------------


def _chunks(varbinds: list[Varbind], size: int) -> list[list[Varbind]]:
    out: list[list[Varbind]] = []
    current: list[Varbind] = []
    seen: set[str] = set()
    for vb in varbinds:
        if current and (vb.alone or current[-1].alone or len(current) >= size or vb.oid in seen):
            out.append(current)
            current, seen = [], set()
        current.append(vb)
        seen.add(vb.oid)
    if current:
        out.append(current)
    return out


async def _send(session: SnmpSession, varbinds: list[Varbind]) -> Reply:
    """Send one SET PDU through the session (its transport, retries and SNMPv3 security)."""
    async with session._io_lock:
        session._request_id = session._request_id % 0x7FFFFFFF + 1
        request_id = session._request_id
        body = b"".join(_tlv(T_SEQUENCE, _oid(parse_oid(vb.oid)) + _encode_value(vb.kind, vb.value)) for vb in varbinds)
        pdu = _tlv(PDU_SET, _integer(request_id) + _integer(0) + _integer(0) + _tlv(T_SEQUENCE, body))
        if session._usm is not None:
            return await session._request_v3_unlocked(pdu, request_id)
        wire = session._wire_version
        packet = _tlv(T_SEQUENCE, _integer(wire) + _tlv(T_OCTETS, session.credentials.community) + pdu)

        def accept(item: bytes) -> Reply | None:
            try:
                reply = decode_message(item)
            except BerError:
                return None
            return reply if reply.request_id == request_id and reply.pdu_tag == PDU_RESPONSE and reply.version == wire else None

        return await session._exchange_unlocked(packet, accept)


def _refusal(chunk: list[Varbind], reply: Reply) -> str:
    name = STATUS_NAMES.get(reply.status, f"error {reply.status}")
    if 1 <= reply.index <= len(chunk):
        vb = chunk[reply.index - 1]
        return f"the device refused to write {vb.leaf or 'an object'} ({vb.oid}): {name}"
    return f"the device refused a write: {name}"


def undo_sequence(applied: list[Varbind]) -> list[Varbind]:
    """The varbinds that write back what `applied` wrote: last first, one write per object."""
    sequence = [undo for vb in reversed(applied) for undo in vb.undo]
    last = {vb.oid: number for number, vb in enumerate(sequence)}
    return [vb for number, vb in enumerate(sequence) if last[vb.oid] == number]


async def _write_all(session: SnmpSession, varbinds: list[Varbind]) -> AdapterFault | None:
    """Write `varbinds`; the first fault is returned (a refusal is a `RejectedByDevice`), None when all is written."""
    for chunk in _chunks(varbinds, session.settings.max_varbinds_per_pdu):
        try:
            reply = await _send(session, chunk)
        except AdapterFault as exc:
            return exc
        if reply.status != 0:
            return RejectedByDevice(_refusal(chunk, reply))
    return None


async def _unwind(session: SnmpSession, applied: list[Varbind]) -> FaultEffect:
    """Write back the PDUs already applied; `UNCHANGED` only when everything is restored."""
    if not applied:
        return FaultEffect.UNCHANGED
    sequence = undo_sequence(applied)
    failure = await _write_all(session, sequence) if sequence else None
    if failure is not None or not all(vb.covered for vb in applied):
        return FaultEffect.MODIFIED
    return FaultEffect.UNCHANGED


async def check_current(session: SnmpSession, plan: SetPlan) -> None:
    """Raise `Conflict` when an object read by `prepare` has another value now."""
    if not plan.baseline:
        return
    current = await session.get(list(plan.baseline))
    if any(current.get(oid) != value for oid, value in plan.baseline.items()):
        raise Conflict("the device changed since prepare: an object to write has another value now")


async def _after_timeout(
    session: SnmpSession, plan: SetPlan, chunk: list[Varbind], applied: list[Varbind]
) -> Timeout:
    """The reply to a SET is lost: read the objects back to know whether it was applied."""
    effect = FaultEffect.UNCERTAIN
    checkable = [vb for vb in chunk if not vb.sensitive]
    if checkable:
        try:
            current = await session.get([vb.oid for vb in checkable])
        except AdapterFault:
            current = None
        if current is not None:
            same = all(current.get(vb.oid) == plan.baseline.get(vb.oid) for vb in checkable)
            effect = await _unwind(session, applied) if same else FaultEffect.MODIFIED
    return Timeout("the device did not answer a write", effect=effect, retryable=effect == FaultEffect.UNCHANGED)


async def apply_plan(session: SnmpSession, plan: SetPlan) -> tuple[int, str]:
    """Send the SETs; return the number of varbinds written and the revert token."""
    applied: list[Varbind] = []
    for chunk in _chunks(plan.varbinds, session.settings.max_varbinds_per_pdu):
        try:
            reply = await _send(session, chunk)
        except Timeout:
            timed_out = await _after_timeout(session, plan, chunk, applied)
            timed_out.reached_varbinds = list(applied) + list(chunk)  # type: ignore[attr-defined]
            raise timed_out from None
        except AdapterFault as exc:
            exc.effect = await _unwind(session, applied)
            exc.reached_varbinds = list(applied)  # type: ignore[attr-defined]
            raise
        if reply.status != 0:
            refused = RejectedByDevice(_refusal(chunk, reply), effect=await _unwind(session, applied))
            refused.reached_varbinds = list(applied)  # type: ignore[attr-defined]
            raise refused
        applied.extend(chunk)
    return len(applied), encode_revert(undo_sequence(applied))


# ----- revert token -----------------------------------------------------------------------------------


def encode_revert(sequence: list[Varbind]) -> str:
    """The revert token: the varbinds that restore the previous values, as URL-safe text."""
    items = []
    for vb in sequence:
        value = base64.b64encode(vb.value).decode("ascii") if vb.kind == "octets" else vb.value
        items.append([vb.oid, vb.kind, value, vb.alone])
    raw = json.dumps({"v": 1, "u": items}, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _prefixes(models: list[MapFile]) -> tuple[set[tuple[int, ...]], set[int]]:
    found: set[tuple[int, ...]] = set()
    for model in models:
        for node in model.nodes:
            found.update(parse_oid(column.oid) for column in node.columns)
    return found, {len(arcs) for arcs in found}


def decode_revert(token: str, models: list[MapFile]) -> list[Varbind]:
    """Read a revert token; every item is checked, and must write an object of a loaded model."""
    try:
        if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
            raise ValueError
        data = json.loads(base64.urlsafe_b64decode(token.encode("ascii")))
        items = data["u"]
        if data["v"] != 1 or not isinstance(items, list) or len(items) > MAX_UNDO:
            raise ValueError
        columns, lengths = _prefixes(models)
        out = []
        for oid, kind, value, alone in items:
            arcs = parse_oid(oid) if isinstance(oid, str) and OID_TEXT_RE.match(oid) else ()
            if not any(arcs[:size] in columns for size in lengths) or kind not in KINDS or type(alone) is not bool:
                raise ValueError
            if kind == "octets":
                value = base64.b64decode(value, validate=True)
                ok = len(value) <= MAX_BODY_BYTES
            elif kind == "ipaddress":
                ok = isinstance(value, str) and bool(ipaddress.IPv4Address(value))
            elif kind == "oid":
                ok = isinstance(value, str) and bool(parse_oid(value))
            else:
                ok = type(value) is int and -(2**31) <= value <= 2**32 - 1
            if not ok:
                raise ValueError
            out.append(Varbind(oid, kind, value, alone=alone))
        return out
    except (ValueError, TypeError, KeyError, binascii.Error, UnicodeError, ValidationFailed):
        raise ValidationFailed("the revert token is not valid") from None


async def undo_plan(session: SnmpSession, sequence: list[Varbind]) -> None:
    """Write the previous values back (rollback `INVERSE_COMMANDS`)."""
    written = 0
    for chunk in _chunks(sequence, session.settings.max_varbinds_per_pdu):
        failure = await _write_all(session, chunk)
        if failure is not None:
            failure.effect = FaultEffect.UNCERTAIN if isinstance(failure, Timeout) else (
                FaultEffect.MODIFIED if written else FaultEffect.UNCHANGED
            )
            raise failure
        written += len(chunk)
