"""Load and validate the `*.map.json` correspondence file, and convert SNMP values to RFC 7951 JSON (WP1115).

A model is a YANG module `yang/<module>.yang` together with its map file `mappings/<module>.map.json`. The map file
gives the OID, the SMI type, the access and the enumerations of each object; the YANG module gives what the map file
does not copy: the base type of a leaf, the names of its bits, and the `snmpmap:display-hint` of its typedef.
"""

from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

from nos_adapter import ValidationFailed
from nos_snmp.snmp_client import SnmpValue, oid_text

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_YANG_DEPTH = 64
MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
OID_RE = re.compile(r"^[0-9]+(\.[0-9]+){1,127}$")

INT_FAMILIES = {
    "int8", "int16", "int32", "uint8", "uint16", "uint32", "enumeration", "counter32", "gauge32", "timeticks",
    "zero-based-counter32", "decimal64",
}
YANG_FAMILY = {name: "int" for name in INT_FAMILIES} | {
    "int64": "counter64", "uint64": "counter64", "counter64": "counter64", "zero-based-counter64": "counter64",
    "boolean": "bool", "string": "octets", "binary": "binary", "bits": "bits", "ipv4-address": "ip",
    "object-identifier": "oid", "object-identifier-128": "oid",
}
SMI_FAMILY = {
    "INTEGER": "int", "Integer32": "int", "Unsigned32": "int", "Gauge32": "int", "Counter32": "int",
    "TimeTicks": "int", "RowStatus": "int", "Counter64": "counter64", "TruthValue": "bool", "IpAddress": "ip",
    "OBJECT IDENTIFIER": "oid", "OCTET STRING": "octets", "DisplayString": "octets", "Opaque": "octets",
    "BITS": "bits",
}
YANG_BUILTIN = {
    "int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64", "string", "boolean", "enumeration",
    "binary", "decimal64", "empty", "identityref", "instance-identifier", "leafref", "union",
}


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
    family: str = ""
    hint: str = ""
    bits: dict[int, str] = field(default_factory=dict)
    names: dict[int, str] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        self.names = {number: name for name, number in self.enum.items()}
        if not self.family:
            self.family = SMI_FAMILY.get(self.smi_type, "")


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


# ----- map file ---------------------------------------------------------------------------------


def _check(condition: bool, reason: str) -> None:
    if not condition:
        raise ValidationFailed(f"invalid map file: {reason}")


def _field(source: dict, key: str, kind: type, where: str, default: Any = None) -> Any:
    value = source.get(key, default)
    _check(isinstance(value, kind), f"{where}: {key} must be a {kind.__name__}")
    return value


def _oid_field(source: dict, key: str, where: str, required: bool = True) -> str:
    value = source.get(key, None if required else "")
    _check(isinstance(value, str) and (bool(OID_RE.match(value)) or (value == "" and not required)),
           f"{where}: {key} must be a dotted OID")
    return value


def _object(raw: Any, where: str) -> dict:
    _check(isinstance(raw, dict), f"{where} must be an object")
    return raw


def _column(raw: Any, where: str) -> Column:
    raw = _object(raw, where)
    enum = _field(raw, "enum", dict, where, {})
    _check(all(isinstance(k, str) and type(v) is int for k, v in enum.items()), f"{where}: enum must map names to integers")
    return Column(
        leaf=_field(raw, "leaf", str, where),
        oid=_oid_field(raw, "oid", where),
        smi_type=_field(raw, "smi_type", str, where),
        access=_field(raw, "access", str, where, "read-only"),
        sensitive=_field(raw, "sensitive", bool, where, False),
        state=_field(raw, "state", bool, where, False),
        enum=dict(enum),
    )


def _node(item: Any, where: str) -> Node:
    item = _object(item, where)
    kind, path = _field(item, "kind", str, where), _field(item, "path", str, where)
    _check(kind in ("scalars", "table") and path.startswith("/"), f"{where}: bad kind or path")
    index = _field(item, "index", list, where, [])
    _check(all(isinstance(name, str) for name in index), f"{where}: index must be a list of names")
    return Node(
        path=path, kind=kind, oid=_oid_field(item, "oid", where),
        columns=[_column(c, where) for c in _field(item, "columns", list, where)], index=list(index),
        rowstatus=_oid_field(item, "rowstatus", where, False), state=_field(item, "state", bool, where, False),
    )


def _trap(item: Any, where: str) -> TrapMap:
    item = _object(item, where)
    payload = _field(item, "payload", list, where, [])
    _check(all(isinstance(oid, str) and OID_RE.match(oid) for oid in payload), f"{where}: payload must be a list of OIDs")
    return TrapMap(
        name=_field(item, "name", str, where), oid=_oid_field(item, "oid", where),
        severity=_field(item, "severity", str, where, "indeterminate"), kind=_field(item, "kind", str, where, "event"),
        payload=list(payload),
    )


def validate_map(raw: dict) -> MapFile:
    """Validate an already parsed map and return it typed."""
    _check(isinstance(raw, dict) and raw.get("format") == 1, "format must be 1")
    result = MapFile(_field(raw, "mib", str, "map"), _field(raw, "yang_module", str, "map"))
    _check(bool(MODULE_NAME_RE.match(result.yang_module)), "yang_module is not a module name")
    result.nodes = [_node(item, f"nodes[{n}]") for n, item in enumerate(_field(raw, "nodes", list, "map", []))]
    result.traps = [_trap(item, f"notifications[{n}]") for n, item in enumerate(_field(raw, "notifications", list, "map", []))]
    return result


def _read_text(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_FILE_BYTES:
            raise ValidationFailed(f"{os.path.basename(path)} is too large")
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeError) as exc:
        raise ValidationFailed(f"cannot read {os.path.basename(path)}") from exc


def load_map(path: str, yang_dir: str | None = None) -> MapFile:
    """Read and validate the JSON map file at `path`; with `yang_dir`, also read what the YANG module adds."""
    try:
        raw = json.loads(_read_text(path))
    except ValueError as exc:
        raise ValidationFailed(f"invalid map file: {os.path.basename(path)} is not valid JSON") from exc
    result = validate_map(raw)
    if yang_dir is not None:
        enrich(result, YangLoader(yang_dir))
    return result


def list_models(package_dir: str) -> list[str]:
    """Names of the modules that have both `yang/<name>.yang` and `mappings/<name>.map.json`."""
    names = []
    try:
        entries = sorted(os.listdir(os.path.join(package_dir, "yang")))
    except OSError:
        return []
    for entry in entries:
        name = entry[: -len(".yang")] if entry.endswith(".yang") else ""
        if MODULE_NAME_RE.match(name) and os.path.isfile(os.path.join(package_dir, "mappings", name + ".map.json")):
            names.append(name)
    return names


def load_model(package_dir: str, name: str) -> MapFile:
    """Load the model `name` of a package, with the information of its YANG module."""
    if not MODULE_NAME_RE.match(name):
        raise ValidationFailed("invalid model name")
    return load_map(os.path.join(package_dir, "mappings", name + ".map.json"), os.path.join(package_dir, "yang"))


# ----- YANG (only what is needed here) ----------------------------------------------------------


@dataclass
class Stmt:
    """A YANG statement: keyword, argument and sub-statements."""

    kw: str
    arg: str
    children: list["Stmt"] = field(default_factory=list)

    def child(self, suffix: str) -> "Stmt | None":
        """First sub-statement whose keyword is `suffix` (with or without a module prefix)."""
        for item in self.children:
            if item.kw == suffix or item.kw.endswith(":" + suffix):
                return item
        return None


_TOKEN = re.compile(
    r"""(?:\s+|//[^\n]*|/\*.*?\*/)|(?P<p>[{};+])|"(?P<d>(?:[^"\\]|\\.)*)"|'(?P<s>[^']*)'|(?P<w>[^\s{};"']+)""", re.S
)


def _need(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _tokens(text: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        match = _TOKEN.match(text, pos)
        _need(match is not None, "bad token")
        pos = match.end()
        kind = match.lastgroup
        if kind == "d":
            unescaped = re.sub(r"\\(.)", lambda e: {"n": "\n", "t": "\t"}.get(e.group(1), e.group(1)), match.group("d"))
            out.append(("s", unescaped))
        elif kind:
            out.append((kind, match.group(kind)))
    return out


def parse_yang(text: str) -> Stmt:
    """Parse YANG text into a synthetic root statement; raise `ValueError` when it is malformed."""
    tokens = _tokens(text)
    root = Stmt("", "")
    stack = [root]
    pos = 0
    while pos < len(tokens):
        if tokens[pos] == ("p", "}"):
            _need(len(stack) > 1, "unbalanced brace")
            stack.pop()
            pos += 1
            continue
        _need(tokens[pos][0] == "w", "statement expected")
        stmt = Stmt(tokens[pos][1], "")
        pos += 1
        while pos < len(tokens) and tokens[pos] not in (("p", ";"), ("p", "{")):
            _need(tokens[pos][0] != "p" or tokens[pos][1] == "+", "unexpected punctuation")
            stmt.arg += "" if tokens[pos][0] == "p" else tokens[pos][1]
            pos += 1
        _need(pos < len(tokens), "unterminated statement")
        stack[-1].children.append(stmt)
        if tokens[pos] == ("p", "{"):
            stack.append(stmt)
            _need(len(stack) <= MAX_YANG_DEPTH, "nesting too deep")
        pos += 1
    _need(len(stack) == 1, "unbalanced brace")
    return root


@dataclass
class YangModule:
    """The parts of a YANG module that the adapter uses."""

    name: str
    imports: dict[str, str] = field(default_factory=dict)
    typedefs: dict[str, Stmt] = field(default_factory=dict)
    leaves: dict[str, Stmt] = field(default_factory=dict)


def _module_of(root: Stmt) -> YangModule | None:
    module = next((item for item in root.children if item.kw == "module"), None)
    if module is None:
        return None
    result = YangModule(module.arg)
    stack = list(module.children)
    while stack:
        stmt = stack.pop()
        if stmt.kw == "typedef":
            result.typedefs[stmt.arg] = stmt
        elif stmt.kw == "import":
            prefix = stmt.child("prefix")
            if prefix is not None:
                result.imports[prefix.arg] = stmt.arg
        elif stmt.kw == "leaf":
            oid, kind = stmt.child("oid"), stmt.child("type")
            if oid is not None and kind is not None:
                result.leaves[oid.arg] = kind
        stack.extend(stmt.children)
    return result


class YangLoader:
    """Reads the YANG modules of a package directory, each one once."""

    def __init__(self, yang_dir: str) -> None:
        self.yang_dir = yang_dir
        self._cache: dict[str, YangModule | None] = {}

    def get(self, name: str | None) -> YangModule | None:
        """The module `name`, or None when it is not in the package or cannot be parsed."""
        if not name or not MODULE_NAME_RE.match(name):
            return None
        if name not in self._cache:
            module = None
            path = os.path.join(self.yang_dir, name + ".yang")
            if os.path.isfile(path):
                try:
                    module = _module_of(parse_yang(_read_text(path)))
                except (ValueError, ValidationFailed):
                    module = None
            self._cache[name] = module
        return self._cache[name]

    def resolve(self, module: YangModule, stmt: Stmt) -> tuple[str, str, dict[int, str]]:
        """Follow a type through its typedefs; return `(base type, display hint, bit names)`."""
        hint = ""
        for _ in range(16):
            if stmt.arg == "bits":
                bits = {}
                for bit in stmt.children:
                    position = bit.child("position")
                    if bit.kw == "bit" and position is not None and position.arg.isdigit():
                        bits[int(position.arg)] = bit.arg
                return "bits", hint, bits
            if stmt.arg in YANG_BUILTIN:
                return stmt.arg, hint, {}
            prefix, _, local = stmt.arg.rpartition(":")
            target = self.get(module.imports.get(prefix)) if prefix else module
            definition = target.typedefs.get(local) if target is not None else None
            inner = definition.child("type") if definition is not None else None
            if target is None or definition is None or inner is None:
                return local, hint, {}
            hint = hint or (definition.child("display-hint").arg if definition.child("display-hint") else "")
            module, stmt = target, inner
        return "", hint, {}


def enrich(mapping: MapFile, loader: YangLoader) -> None:
    """Add to each column its base type family, display hint and bit names, read from the YANG module."""
    module = loader.get(mapping.yang_module)
    for node in mapping.nodes:
        for column in node.columns:
            stmt = module.leaves.get(column.oid) if module is not None else None
            if module is None or stmt is None:
                continue
            base, column.hint, column.bits = loader.resolve(module, stmt)
            column.family = YANG_FAMILY.get(base) or SMI_FAMILY.get(column.smi_type, "")


# ----- values ------------------------------------------------------------------------------------


_FORMATS = {
    "d": lambda chunk: str(int.from_bytes(chunk, "big")),
    "x": lambda chunk: chunk.hex(),
    "o": lambda chunk: format(int.from_bytes(chunk, "big"), "o"),
    "a": lambda chunk: chunk.decode("ascii", "replace"),
    "t": lambda chunk: chunk.decode("utf-8", "replace"),
}
_HINT_ITEM = re.compile(r"(\*?)([0-9]+)([doxat])(?:([^0-9*])([^0-9*])?)?")


def parse_display_hint(hint: str) -> list[tuple[bool, int, str, str, str]] | None:
    """Parse an RFC 2579 display hint into `(star, length, format, separator, terminator)` items."""
    specs = []
    pos = 0
    while pos < len(hint):
        match = _HINT_ITEM.match(hint, pos)
        if match is None:
            return None
        star, length, fmt, sep, term = match.groups(default="")
        specs.append((bool(star), int(length), fmt, sep, term if star else ""))
        pos = match.end()
    return specs or None


def apply_display_hint(hint: str, data: bytes) -> str | None:
    """Render `data` with the display hint `hint` (RFC 2579); None when the hint cannot be applied."""
    specs = parse_display_hint(hint)
    if specs is None:
        return None
    out: list[str] = []
    pos, number, terminated = 0, 0, False
    while pos < len(data):
        star, length, fmt, sep, term = specs[min(number, len(specs) - 1)]
        number += 1
        repeat = data[pos] if star else 1
        pos += star
        for turn in range(repeat):
            chunk = data[pos : pos + length]
            pos += len(chunk)
            terminated = bool(term) and turn == repeat - 1
            out += [_FORMATS[fmt](chunk), term if terminated else sep]
    return "".join(out if terminated or not out else out[:-1])


def _text(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    printable = "\ufffd" not in text and all(ch.isprintable() or ch in "\n\t" for ch in text)
    return text if printable else ":".join(f"{byte:02x}" for byte in data)


def _bit_names(column: Column, data: bytes) -> str:
    return " ".join(
        name for position, name in sorted(column.bits.items())
        if position // 8 < len(data) and data[position // 8] & (0x80 >> position % 8)
    )


def to_json(column: Column, value: SnmpValue) -> Any:
    """Render an SNMP value as the RFC 7951 JSON value of `column`; None when it has no JSON form."""
    kind = value.kind
    if kind in ("integer", "counter32", "gauge32", "timeticks"):
        number = value.value
        if column.family == "bool":
            return {1: True, 2: False}.get(number)
        if column.names:
            return column.names.get(number)
        return str(number) if column.family == "counter64" else number
    if kind == "counter64":
        return str(value.value)
    if kind in ("octets", "opaque"):
        data = value.value
        if column.family == "bits":
            return _bit_names(column, data)
        if column.hint:
            rendered = apply_display_hint(column.hint, data)
            if rendered is not None:
                return rendered
        if column.family == "binary":
            return base64.b64encode(data).decode("ascii")
        return _text(data)
    if kind == "ipaddress":
        return value.value
    if kind == "oid":
        return oid_text(value.value)
    return None


_PLAIN_INDEX = Column(leaf="", oid="1.3", smi_type="Integer32", family="int")


def decode_index(node: Node, arcs: tuple[int, ...]) -> dict[str, Any] | None:
    """Rebuild the key leaves of a table row from the instance part of an OID; None when it does not fit."""
    columns = {column.leaf: column for column in node.columns}
    out: dict[str, Any] = {}
    pos = 0
    for number, name in enumerate(node.index):
        column = columns.get(name, _PLAIN_INDEX)
        if column.family in ("octets", "binary", "oid"):
            # length-prefixed, or (last index only) the rest of the OID when it is not
            prefixed = pos < len(arcs) and (number < len(node.index) - 1 or arcs[pos] == len(arcs) - pos - 1)
            start = pos + prefixed
            stop = start + arcs[pos] if prefixed else len(arcs)
            part, pos = arcs[start:stop], stop
            if stop > len(arcs) or (column.family != "oid" and max(part, default=0) > 255):
                return None
            value = SnmpValue("oid", part) if column.family == "oid" else SnmpValue("octets", bytes(part))
        else:
            width = 4 if column.family == "ip" else 1
            part, pos = arcs[pos : pos + width], pos + width
            if len(part) < width:
                return None
            value = SnmpValue("ipaddress", ".".join(map(str, part))) if width == 4 else SnmpValue("integer", part[0])
        rendered = to_json(column, value)
        if rendered is None:
            return None
        out[name] = rendered
    return out if pos == len(arcs) else None
