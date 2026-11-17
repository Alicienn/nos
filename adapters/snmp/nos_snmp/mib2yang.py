"""Convert a MIB into a YANG module plus a `*.map.json` correspondence file (WP1114).

The conversion follows RFC 6643 (SMIv2 to YANG). The MIB text is read by a small SMIv2 reader written for this
project (no third-party parser: it needs no network access and no base MIB files, the standard SNMPv2 modules are
built in). The output is deterministic: sorted, no timestamp.

Naming: the YANG name of an object is the kebab case of its full SMI identifier; on a collision the object with the
higher OID gets the suffix `-2`, `-3`, ... A parent OID holding scalars or tables becomes a container, a table becomes
a list named after its entry, an `AUGMENTS` entry becomes an `augment` of the base list.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

MAP_MODULE = "nos-snmp-map"
MAP_PREFIX = "snmpmap"
REVISION_NOTE = "Converted from {mib}."
MAX_MIB_BYTES = 8 * 1024 * 1024

MAP_MODULE_TEXT = '''module nos-snmp-map {
  yang-version 1.1;
  namespace "urn:nos:snmp:map";
  prefix snmpmap;

  description
    "Extension statements that record, on YANG nodes, the SNMP object each node comes from.
     Written for the NOS SNMP adapter; contains no vendor content.";

  extension oid {
    argument value;
    description "Dotted OID of the scalar, table or column.";
  }

  extension smi-type {
    argument value;
    description "SMI syntax of the object, for example Integer32 or DisplayString.";
  }

  extension access {
    argument value;
    description "MAX-ACCESS of the object.";
  }

  extension rowstatus {
    argument value;
    description "Dotted OID of the RowStatus column of the table.";
  }

  extension sensitive {
    argument value;
    description "true when the value is a secret and must never be read back or logged.";
  }

  extension display-hint {
    argument value;
    description "DISPLAY-HINT of the textual convention the typedef comes from.";
  }
}
'''


class MibConversionError(Exception):
    """The MIB cannot be converted (the message names the file, the line and the object at fault)."""

    def __init__(self, message: str, file: str | None = None, line: int | None = None):
        self.detail = message
        text = message
        if file is not None:
            text = f"{file}:{line}: {message}" if line else f"{file}: {message}"
        super().__init__(text)


# ---------------------------------------------------------------- tokens


@dataclass
class Tok:
    kind: str  # id, num, str, hex, sym
    text: str
    line: int


_TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
   |(?P<comment>--.*?(?:--|$))
   |(?P<str>"[^"]*")
   |(?P<hex>'[0-9A-Fa-f]*'[HhBb])
   |(?P<assign>::=)
   |(?P<dots>\.\.)
   |(?P<num>-?\d+)
   |(?P<id>[A-Za-z][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*)
   |(?P<sym>[{}(),;|\[\]])
    """,
    re.X | re.M,
)


def tokenize(text: str, path: str) -> list[Tok]:
    """Split MIB text into tokens, with line numbers; comments are dropped."""
    toks: list[Tok] = []
    pos, line, size = 0, 1, len(text)
    while pos < size:
        match = _TOKEN.match(text, pos)
        if match is None:
            raise MibConversionError(f"unexpected character {text[pos]!r}", path, line)
        kind, raw = match.lastgroup, match.group()
        if kind in ("str", "id", "num", "sym", "hex"):
            toks.append(Tok(kind, raw[1:-1] if kind == "str" else raw, line))
        elif kind in ("assign", "dots"):
            toks.append(Tok("sym", raw, line))
        line += raw.count("\n")
        pos = match.end()
    return toks


# ---------------------------------------------------------------- parsed module


@dataclass
class Syntax:
    """A SYNTAX clause: a type name, its constraints and its named numbers."""

    name: str
    line: int
    seq_of: str = ""
    ranges: list[tuple[str, str]] = field(default_factory=list)
    sizes: list[tuple[str, str]] = field(default_factory=list)
    enums: list[tuple[str, int]] = field(default_factory=list)
    bits: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class Def:
    """One definition of a MIB module."""

    ident: str
    kind: str  # oid, object, notification, tc, seq, identity, other
    line: int
    oid: list[tuple[str | None, int | None]] = field(default_factory=list)
    syntax: Syntax | None = None
    access: str = ""
    index: list[str] = field(default_factory=list)
    augments: str = ""
    implied: bool = False
    objects: list[str] = field(default_factory=list)
    description: str = ""
    last_updated: str = ""
    display_hint: str = ""


@dataclass
class Module:
    name: str
    path: str
    imports: dict[str, tuple[str, int]] = field(default_factory=dict)  # symbol -> (module, line)
    import_modules: dict[str, int] = field(default_factory=dict)  # module -> line
    defs: dict[str, Def] = field(default_factory=dict)


_MACROS = {
    "MODULE-IDENTITY", "OBJECT-IDENTITY", "OBJECT-TYPE", "NOTIFICATION-TYPE", "MODULE-COMPLIANCE",
    "OBJECT-GROUP", "NOTIFICATION-GROUP", "AGENT-CAPABILITIES", "TRAP-TYPE",
}
_CLAUSES = {
    "SYNTAX", "UNITS", "MAX-ACCESS", "ACCESS", "STATUS", "DESCRIPTION", "REFERENCE", "INDEX", "AUGMENTS", "DEFVAL",
    "OBJECTS", "LAST-UPDATED", "ORGANIZATION", "CONTACT-INFO", "REVISION", "DISPLAY-HINT",
}
_BASE_TYPES = {
    "INTEGER", "Integer32", "Unsigned32", "UInteger32", "Counter32", "Counter64", "Counter", "Gauge32", "Gauge",
    "TimeTicks", "IpAddress", "NetworkAddress", "Opaque", "BITS", "OCTET STRING", "OBJECT IDENTIFIER",
}
_SMI_OIDS = {
    "iso": (1,), "org": (1, 3), "dod": (1, 3, 6), "internet": (1, 3, 6, 1), "directory": (1, 3, 6, 1, 1),
    "mgmt": (1, 3, 6, 1, 2), "mib-2": (1, 3, 6, 1, 2, 1), "transmission": (1, 3, 6, 1, 2, 1, 10),
    "experimental": (1, 3, 6, 1, 3), "private": (1, 3, 6, 1, 4), "enterprises": (1, 3, 6, 1, 4, 1),
    "security": (1, 3, 6, 1, 5), "snmpV2": (1, 3, 6, 1, 6), "snmpDomains": (1, 3, 6, 1, 6, 1),
    "snmpProxys": (1, 3, 6, 1, 6, 2), "snmpModules": (1, 3, 6, 1, 6, 3), "zeroDotZero": (0, 0),
}
_BUILTIN_MODULES = {"SNMPv2-SMI", "SNMPv2-TC", "SNMPv2-CONF", "RFC1155-SMI", "RFC-1212", "RFC-1215"}
_MIB_EXTENSIONS = ("", ".mib", ".my", ".txt", ".MIB")


def _starts_definition(toks: list[Tok], j: int) -> bool:
    """True when the identifier at `toks[j]` starts a new definition (or is `END`)."""
    tok = toks[j]
    if tok.kind != "id":
        return False
    if tok.text == "END":
        return True
    nxt = toks[j + 1].text if j + 1 < len(toks) else ""
    if nxt in _MACROS or nxt == "::=":
        return True
    return nxt == "OBJECT" and j + 3 < len(toks) and toks[j + 2].text == "IDENTIFIER" and toks[j + 3].text == "::="


def _balanced_end(toks: list[Tok], start: int, path: str) -> int:
    """Index just after the brace group that opens at `toks[start]`."""
    depth = 0
    for j in range(start, len(toks)):
        if toks[j].text == "{":
            depth += 1
        elif toks[j].text == "}":
            depth -= 1
            if depth == 0:
                return j + 1
    raise MibConversionError("unbalanced braces", path, toks[start].line)


def _value(tok: Tok) -> str:
    """Numeric value of a number token, as text; `MIN` and `MAX` become the YANG keywords."""
    if tok.kind == "hex":
        body, base = tok.text[1:-2], tok.text[-1].lower()
        return str(int(body or "0", 16 if base == "h" else 2))
    return {"MIN": "min", "MAX": "max"}.get(tok.text, tok.text)


def _parse_ranges(toks: list[Tok]) -> list[tuple[str, str]]:
    parts: list[tuple[str, str]] = []
    cur: list[Tok] = []
    for tok in toks + [Tok("sym", "|", 0)]:
        if tok.text == "|":
            vals = [t for t in cur if t.text != ".."]
            if vals:
                parts.append((_value(vals[0]), _value(vals[-1])))
            cur = []
        else:
            cur.append(tok)
    return parts


def _parse_named_numbers(toks: list[Tok], path: str) -> list[tuple[str, int]]:
    items: list[tuple[str, int]] = []
    j = 0
    while j < len(toks):
        tok = toks[j]
        if tok.kind == "id" and j + 3 < len(toks) and toks[j + 1].text == "(":
            try:
                items.append((tok.text, int(toks[j + 2].text)))
            except ValueError:
                raise MibConversionError(f"bad number for '{tok.text}'", path, tok.line) from None
            j += 4
        elif tok.text == ",":
            j += 1
        else:
            raise MibConversionError(f"unexpected '{tok.text}' in named numbers", path, tok.line)
    return items


def _parse_syntax(toks: list[Tok], path: str, line: int) -> Syntax:
    if not toks:
        raise MibConversionError("empty SYNTAX clause", path, line)
    head = toks[0]
    if head.text == "SEQUENCE" and len(toks) >= 3 and toks[1].text == "OF":
        return Syntax("SEQUENCE OF", head.line, seq_of=toks[2].text)
    if head.text == "OCTET" and len(toks) > 1 and toks[1].text == "STRING":
        name, rest = "OCTET STRING", toks[2:]
    elif head.text == "OBJECT" and len(toks) > 1 and toks[1].text == "IDENTIFIER":
        name, rest = "OBJECT IDENTIFIER", toks[2:]
    elif head.kind == "id":
        name, rest = head.text, toks[1:]
    else:
        raise MibConversionError(f"unexpected '{head.text}' in SYNTAX", path, head.line)
    syn = Syntax(name, head.line)
    if rest and rest[0].text == "{":
        items = _parse_named_numbers(rest[1:-1] if rest[-1].text == "}" else rest[1:], path)
        if name == "BITS":
            syn.bits = items
        else:
            syn.enums = items
    elif rest and rest[0].text == "(":
        inner = rest[1:-1] if rest[-1].text == ")" else rest[1:]
        if inner and inner[0].text == "SIZE":
            sizes = inner[1:]
            if sizes and sizes[0].text == "(" and sizes[-1].text == ")":
                sizes = sizes[1:-1]
            syn.sizes = _parse_ranges(sizes)
        else:
            if inner and inner[0].text == "(" and inner[-1].text == ")":
                inner = inner[1:-1]
            syn.ranges = _parse_ranges(inner)
    elif rest:
        raise MibConversionError(f"unexpected '{rest[0].text}' in SYNTAX", path, rest[0].line)
    return syn


def _split_clauses(toks: list[Tok]) -> dict[str, list[Tok]]:
    """Group the tokens of a macro body by clause keyword; the first occurrence of a keyword wins."""
    clauses: dict[str, list[Tok]] = {}
    key = ""
    depth = 0
    for tok in toks:
        if depth == 0 and tok.kind == "id" and tok.text in _CLAUSES:
            key = tok.text
            clauses.setdefault(key, [])
            if key in clauses and clauses[key]:
                key = key + "#dup"
                clauses.setdefault(key, [])
            continue
        if tok.kind == "sym":
            depth += tok.text in ("{", "(")
            depth -= tok.text in ("}", ")")
        if key:
            clauses[key].append(tok)
    return clauses


def _name_list(toks: list[Tok]) -> list[str]:
    return [t.text for t in toks if t.kind == "id"]


def _parse_oid(toks: list[Tok], path: str, line: int) -> list[tuple[str | None, int | None]]:
    items: list[tuple[str | None, int | None]] = []
    j = 0
    while j < len(toks):
        tok = toks[j]
        if tok.kind == "num":
            items.append((None, int(tok.text)))
            j += 1
        elif tok.kind == "id":
            if j + 3 < len(toks) and toks[j + 1].text == "(" and toks[j + 2].kind == "num":
                items.append((tok.text, int(toks[j + 2].text)))
                j += 4
            else:
                items.append((tok.text, None))
                j += 1
        else:
            raise MibConversionError(f"unexpected '{tok.text}' in an OID", path, tok.line)
    if not items:
        raise MibConversionError("empty OID", path, line)
    return items


def _text(toks: list[Tok]) -> str:
    return " ".join(t.text for t in toks if t.kind == "str")


def parse_module(text: str, path: str) -> Module:
    """Parse the text of one MIB module."""
    toks = tokenize(text, path)
    if len(toks) < 5 or toks[1].text != "DEFINITIONS" or toks[2].text != "::=" or toks[3].text != "BEGIN":
        raise MibConversionError("expected '<NAME> DEFINITIONS ::= BEGIN'", path, toks[0].line if toks else 1)
    mod = Module(toks[0].text, path)
    i = 4
    if toks[i].text == "EXPORTS":
        while i < len(toks) and toks[i].text != ";":
            i += 1
        i += 1
    if i < len(toks) and toks[i].text == "IMPORTS":
        i += 1
        pending: list[Tok] = []
        while i < len(toks) and toks[i].text != ";":
            tok = toks[i]
            if tok.text == "FROM":
                if i + 1 >= len(toks):
                    raise MibConversionError("missing module name after FROM", path, tok.line)
                source = toks[i + 1]
                mod.import_modules.setdefault(source.text, source.line)
                for sym in pending:
                    if sym.text != ",":
                        mod.imports[sym.text] = (source.text, sym.line)
                pending = []
                i += 2
                continue
            pending.append(tok)
            i += 1
        i += 1
    while i < len(toks):
        tok = toks[i]
        if tok.text == "END":
            return mod
        if tok.kind != "id":
            raise MibConversionError(f"unexpected '{tok.text}'", path, tok.line)
        i = _parse_definition(mod, toks, i, path)
    raise MibConversionError("missing END", path, toks[-1].line)


def _parse_definition(mod: Module, toks: list[Tok], i: int, path: str) -> int:
    name, nxt = toks[i], toks[i + 1] if i + 1 < len(toks) else Tok("sym", "", toks[i].line)
    if nxt.text in _MACROS:
        j, depth = i + 2, 0
        while j < len(toks) and not (toks[j].text == "::=" and depth == 0):
            depth += (toks[j].text == "{") - (toks[j].text == "}")
            j += 1
        if j + 1 >= len(toks):
            raise MibConversionError(f"'{name.text}' has no '::= {{ ... }}'", path, name.line)
        body = _split_clauses(toks[i + 2:j])
        if nxt.text == "TRAP-TYPE":
            mod.defs[name.text] = Def(name.text, "other", name.line, description="TRAP-TYPE")
            return j + 2
        if toks[j + 1].text != "{":
            raise MibConversionError(f"'{name.text}': expected '{{' after '::='", path, toks[j + 1].line)
        end = _balanced_end(toks, j + 1, path)
        oid = _parse_oid(toks[j + 2:end - 1], path, name.line)
        mod.defs[name.text] = _macro_def(name, nxt.text, body, oid, path)
        return end
    if nxt.text == "OBJECT" and i + 3 < len(toks) and toks[i + 2].text == "IDENTIFIER" and toks[i + 3].text == "::=":
        if toks[i + 4].text != "{":
            raise MibConversionError(f"'{name.text}': expected '{{' after '::='", path, toks[i + 4].line)
        end = _balanced_end(toks, i + 4, path)
        mod.defs[name.text] = Def(name.text, "oid", name.line, oid=_parse_oid(toks[i + 5:end - 1], path, name.line))
        return end
    if nxt.text == "::=":
        j = i + 2
        depth = 0
        while j < len(toks):
            if depth == 0 and _starts_definition(toks, j):
                break
            depth += (toks[j].text == "{") - (toks[j].text == "}")
            j += 1
        mod.defs[name.text] = _type_def(name, toks[i + 2:j], path)
        return j
    raise MibConversionError(f"unexpected '{nxt.text}' after '{name.text}'", path, nxt.line)


def _macro_def(name: Tok, macro: str, body: dict[str, list[Tok]], oid: list, path: str) -> Def:
    ident, line = name.text, name.line
    if macro == "OBJECT-TYPE":
        access = _name_list(body.get("MAX-ACCESS", []) or body.get("ACCESS", []))
        if "SYNTAX" not in body:
            raise MibConversionError(f"'{ident}' has no SYNTAX", path, line)
        access = ["read-write" if a == "write-only" else a for a in access]
        defn = Def(ident, "object", line, oid=oid, access=access[0] if access else "not-accessible")
        defn.syntax = _parse_syntax(body["SYNTAX"], path, line)
        defn.index = [t for t in _name_list(body.get("INDEX", [])) if t != "IMPLIED"]
        defn.implied = any(t.text == "IMPLIED" for t in body.get("INDEX", []))
        aug = _name_list(body.get("AUGMENTS", []))
        defn.augments = aug[0] if aug else ""
        return defn
    if macro == "NOTIFICATION-TYPE":
        return Def(ident, "notification", line, oid=oid, objects=_name_list(body.get("OBJECTS", [])))
    if macro == "MODULE-IDENTITY":
        stamp = body.get("LAST-UPDATED", [])
        return Def(ident, "identity", line, oid=oid, description=_text(body.get("DESCRIPTION", [])),
                   last_updated=stamp[0].text if stamp else "")
    return Def(ident, "oid", line, oid=oid)


def _type_def(name: Tok, body: list[Tok], path: str) -> Def:
    if not body:
        raise MibConversionError(f"'{name.text}': missing type after '::='", path, name.line)
    if body[0].text == "SEQUENCE":
        return Def(name.text, "seq", name.line)
    if body[0].text == "TEXTUAL-CONVENTION":
        clauses = _split_clauses(body[1:])
        if "SYNTAX" not in clauses:
            raise MibConversionError(f"'{name.text}' has no SYNTAX", path, name.line)
        defn = Def(name.text, "tc", name.line, description=_text(clauses.get("DESCRIPTION", [])))
        defn.syntax = _parse_syntax(clauses["SYNTAX"], path, name.line)
        defn.display_hint = _text(clauses.get("DISPLAY-HINT", []))
        return defn
    defn = Def(name.text, "tc", name.line)
    defn.syntax = _parse_syntax(body, path, name.line)
    return defn


# ---------------------------------------------------------------- loading


class Loader:
    """Finds, parses and caches MIB modules in a list of directories."""

    def __init__(self, dirs: list[str]):
        self.dirs = list(dirs)
        self.modules: dict[str, Module] = {}
        self.models: dict[str, Model] = {}
        self.warnings: list[str] = []
        self._loading: set[str] = set()

    def find_file(self, name: str) -> str | None:
        for directory in self.dirs:
            for ext in _MIB_EXTENSIONS:
                path = os.path.join(directory, name + ext)
                if os.path.isfile(path):
                    return path
        return None

    def read(self, path: str) -> Module:
        try:
            if os.path.getsize(path) > MAX_MIB_BYTES:
                raise MibConversionError("file too large", path)
            with open(path, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError as exc:
            raise MibConversionError(f"cannot read the file ({exc.strerror})", path) from None
        mod = parse_module(text, path)
        self.modules[mod.name] = mod
        return mod

    def get(self, name: str, origin: str = "", line: int = 0) -> Module:
        if name in self.modules:
            return self.modules[name]
        path = self.find_file(name)
        if path is None:
            where = ", ".join(self.dirs) or "(no directory)"
            raise MibConversionError(f"MIB module {name} not found in {where}", origin or None, line or None)
        if name in self._loading:
            raise MibConversionError(f"circular import of {name}", origin, line)
        self._loading.add(name)
        try:
            return self.read(path)
        finally:
            self._loading.discard(name)

    def model(self, name: str) -> Model:
        if name not in self.models:
            self.models[name] = Model(self, self.get(name))
        return self.models[name]

    def dependencies(self, mod: Module, seen: list[str] | None = None) -> list[str]:
        """Non built-in modules needed by `mod`, dependencies first, `mod` last."""
        seen = [] if seen is None else seen
        for dep in sorted(mod.import_modules):
            if dep not in _BUILTIN_MODULES and dep not in seen:
                self.dependencies(self.get(dep, mod.path, mod.import_modules[dep]), seen)
        if mod.name not in seen:
            seen.append(mod.name)
        return seen


# ---------------------------------------------------------------- types


def kebab(identifier: str) -> str:
    """Kebab case of an SMI identifier (`HTTPPort` gives `http-port`)."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", identifier)
    text = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1-\2", text)
    text = re.sub(r"[^a-z0-9-]+", "-", text.lower()).strip("-")
    text = re.sub(r"-{2,}", "-", text)
    if not text or not text[0].isalpha():
        text = "x-" + text if text else "x"
    return text


def prefix_of(yang_module: str, taken: set[str]) -> str:
    """YANG prefix of a module: the name without a trailing `-mib`, hyphens removed."""
    base = re.sub(r"-mib$", "", yang_module).replace("-", "")
    base = re.sub(r"[^a-z0-9]", "", base) or "m"
    if not base[0].isalpha():
        base = "m" + base
    prefix, count = base, 2
    while prefix in taken:
        prefix, count = f"{base}{count}", count + 1
    return prefix


def _fmt_ranges(parts: list[tuple[str, str]]) -> str:
    return " | ".join(lo if lo == hi else f"{lo}..{hi}" for lo, hi in parts)


@dataclass
class TypeInfo:
    yang: str
    smi: str
    range: str = ""
    length: str = ""
    enums: list[tuple[str, int]] = field(default_factory=list)
    bits: list[tuple[str, int]] = field(default_factory=list)
    enum_map: bool = False
    rowstatus: bool = False
    needs: set[str] = field(default_factory=set)


_ROW_STATUS = [("active", 1), ("notInService", 2), ("notReady", 3), ("createAndGo", 4), ("createAndWait", 5),
               ("destroy", 6)]
_STORAGE = [("other", 1), ("volatile", 2), ("nonVolatile", 3), ("permanent", 4), ("readOnly", 5)]
_YANG_TYPES = "ietf-yang-types"
_INET_TYPES = "ietf-inet-types"
# name -> (YANG type, module providing it, fixed range, fixed length, enumeration)
_BUILTIN_TC = {
    "DisplayString": ("string", "", "", "0..255", None),
    "PhysAddress": ("yang:phys-address", _YANG_TYPES, "", "", None),
    "MacAddress": ("yang:mac-address", _YANG_TYPES, "", "", None),
    "TruthValue": ("boolean", "", "", "", None),
    "TimeStamp": ("yang:timestamp", _YANG_TYPES, "", "", None),
    "TimeInterval": ("int32", "", "0..2147483647", "", None),
    "DateAndTime": ("yang:date-and-time", _YANG_TYPES, "", "", None),
    "TestAndIncr": ("int32", "", "0..2147483647", "", None),
    "AutonomousType": ("yang:object-identifier", _YANG_TYPES, "", "", None),
    "InstancePointer": ("yang:object-identifier", _YANG_TYPES, "", "", None),
    "VariablePointer": ("yang:object-identifier", _YANG_TYPES, "", "", None),
    "RowPointer": ("yang:object-identifier", _YANG_TYPES, "", "", None),
    "TDomain": ("yang:object-identifier", _YANG_TYPES, "", "", None),
    "TAddress": ("string", "", "", "1..255", None),
    "RowStatus": ("enumeration", "", "", "", _ROW_STATUS),
    "StorageType": ("enumeration", "", "", "", _STORAGE),
}
# base type -> (YANG type, module providing it, keeps a range, keeps a length)
_BASE_MAP = {
    "Integer32": ("int32", "", True), "Unsigned32": ("uint32", "", True), "UInteger32": ("uint32", "", True),
    "Counter32": ("yang:counter32", _YANG_TYPES, False), "Counter": ("yang:counter32", _YANG_TYPES, False),
    "Counter64": ("yang:counter64", _YANG_TYPES, False), "Gauge32": ("yang:gauge32", _YANG_TYPES, False),
    "Gauge": ("yang:gauge32", _YANG_TYPES, False), "TimeTicks": ("yang:timeticks", _YANG_TYPES, False),
    "IpAddress": ("inet:ipv4-address", _INET_TYPES, False),
    "NetworkAddress": ("inet:ipv4-address", _INET_TYPES, False),
    "OBJECT IDENTIFIER": ("yang:object-identifier", _YANG_TYPES, False),
    "Opaque": ("binary", "", False),
}
_SENSITIVE = re.compile(r"(password|passwd|passphrase|secret|community|private-key|priv-key|auth-key|psk)")


def _clean_text(text: str) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    return " ".join(text.split()).replace("\\", "\\\\").replace('"', '\\"')


def _revision(stamp: str) -> str:
    match = re.match(r"^(\d{12}|\d{10})Z?$", stamp)
    if not match:
        return ""
    digits = match.group(1)
    if len(digits) == 10:
        digits = ("19" if int(digits[:2]) >= 70 else "20") + digits
    return f"{digits[:4]}-{digits[4:6]}-{digits[6:8]}"


# ---------------------------------------------------------------- model of one module


@dataclass
class Obj:
    ident: str
    oid: tuple[int, ...]
    defn: Def
    name: str = ""

    @property
    def access(self) -> str:
        return self.defn.access

    @property
    def dotted(self) -> str:
        return ".".join(str(arc) for arc in self.oid)


def _dotted(oid: tuple[int, ...]) -> str:
    return ".".join(str(arc) for arc in oid)


_UNREADABLE = ("not-accessible", "accessible-for-notify")


class Model:
    """Everything needed to render one module: names, tree, types."""

    def __init__(self, loader: Loader, mod: Module, yang_module: str | None = None):
        self.loader = loader
        self.mod = mod
        self.yang_module = yang_module or mod.name.lower()
        self.warnings: list[str] = []
        self.oids: dict[str, tuple[int, ...]] = {}
        self._busy: set[str] = set()
        self.used_names: set[str] = set()
        self.names: dict[str, str] = {}
        self.needs: set[str] = set()
        self.objects: dict[str, Obj] = {}
        self.entries: dict[str, Obj] = {}
        self.columns: dict[str, list[Obj]] = {}
        self.containers: dict[tuple[int, ...], dict] = {}
        self.augments: list[Obj] = []
        self.notifications: list[Obj] = []
        self.tc_names: dict[str, str] = {}
        self._build()

    # -- helpers

    def warn(self, ident: str, reason: str) -> None:
        text = f"warning: {ident}: {reason}"
        if text not in self.warnings:
            self.warnings.append(text)

    def fail(self, message: str, line: int) -> MibConversionError:
        return MibConversionError(message, self.mod.path, line)

    def oid_tuple(self, items: list, line: int) -> tuple[int, ...]:
        first, num = items[0]
        if first is None or (num is not None and first not in self.mod.defs and first not in _SMI_OIDS):
            result: tuple[int, ...] = (num,)
        else:
            result = self.oid_of(first, line)
        for _name, num in items[1:]:
            if num is None:
                raise self.fail("an OID arc must be a number", line)
            result = result + (num,)
        return result

    def oid_of(self, name: str, line: int) -> tuple[int, ...]:
        """OID of a named node of this module, of an imported module, or of the SMI roots."""
        if name in self.oids:
            return self.oids[name]
        defn = self.mod.defs.get(name)
        if defn is not None and defn.oid:
            if name in self._busy:
                raise self.fail(f"circular OID definition of '{name}'", defn.line)
            self._busy.add(name)
            try:
                self.oids[name] = self.oid_tuple(defn.oid, defn.line)
            finally:
                self._busy.discard(name)
            return self.oids[name]
        source = self.mod.imports.get(name)
        if source is not None and source[0] not in _BUILTIN_MODULES:
            self.oids[name] = self.loader.model(source[0]).oid_of(name, source[1])
            return self.oids[name]
        if name in _SMI_OIDS:
            return _SMI_OIDS[name]
        raise self.fail(f"unknown OID name '{name}'", line)

    def alloc(self, identifier: str) -> str:
        """YANG name of an identifier, made unique with `-2`, `-3`, ... on a collision."""
        if identifier in self.names:
            return self.names[identifier]
        base = kebab(identifier)
        name, count = base, 2
        while name in self.used_names:
            name, count = f"{base}-{count}", count + 1
        self.used_names.add(name)
        self.names[identifier] = name
        return name

    def oid_name(self, oid: tuple[int, ...]) -> str:
        for ident in self.oids:
            if self.oids[ident] == oid and (ident in self.mod.defs or ident in self.mod.imports):
                return ident
        for ident, value in _SMI_OIDS.items():
            if value == oid:
                return ident
        return "node-" + "-".join(str(arc) for arc in oid)

    # -- build

    def _build(self) -> None:
        mod = self.mod
        for dep, line in sorted(mod.import_modules.items()):
            if dep not in _BUILTIN_MODULES:
                self.loader.get(dep, mod.path, line)
        for symbol, (src, line) in sorted(mod.imports.items()):
            if src not in _BUILTIN_MODULES and symbol not in self.loader.get(src).defs:
                raise self.fail(f"'{symbol}' is not defined in {src}", line)
        for ident in sorted(mod.defs):
            if mod.defs[ident].oid:
                self.oid_of(ident, mod.defs[ident].line)
        objs = [Obj(i, self.oids[i], d) for i, d in mod.defs.items() if d.kind == "object"]
        objs.sort(key=lambda o: o.oid)
        seq_names = {i for i, d in mod.defs.items() if d.kind == "seq"}
        tables: set[str] = set()
        for obj in objs:
            obj.name = self.alloc(obj.ident)
            self.objects[obj.ident] = obj
            syn = obj.defn.syntax
            if syn.seq_of:
                tables.add(obj.ident)
            elif obj.defn.index or obj.defn.augments or syn.name in seq_names:
                self.entries[obj.ident] = obj
        by_oid = {entry.oid: entry for entry in self.entries.values()}
        for obj in objs:
            if obj.ident in self.entries or obj.ident in tables:
                continue
            entry = by_oid.get(obj.oid[:-1])
            if entry is not None:
                self.columns.setdefault(entry.ident, []).append(obj)
            else:
                self._container(obj.oid[:-1])["scalars"].append(obj)
        for obj in objs:
            if obj.access in _UNREADABLE and obj.ident not in self.entries and obj.ident not in tables:
                if not self._is_index(obj):
                    self.warn(obj.ident, f"access is {obj.access}, not converted")
            if obj.ident in self.entries and obj.defn.implied:
                self.warn(obj.ident, "IMPLIED index is converted as a normal index")
        for entry in sorted(self.entries.values(), key=lambda o: o.oid):
            if entry.defn.augments:
                self.augments.append(entry)
            else:
                self._container(entry.oid[:-2])["tables"].append(entry)
        notes = [Obj(i, self.oids[i], d) for i, d in mod.defs.items() if d.kind == "notification"]
        for note in sorted(notes, key=lambda o: o.oid):
            note.name = self.alloc(note.ident)
            self.notifications.append(note)
        for ident, defn in sorted(mod.defs.items()):
            if defn.kind == "other":
                self.warn(ident, "TRAP-TYPE (SMIv1 trap) is not converted")
        for oid in sorted(self.containers):
            self.containers[oid]["name"] = self.alloc(self.oid_name(oid))
        for ident in sorted(i for i, d in mod.defs.items() if d.kind == "tc"):
            self.tc_names[ident] = self._tc_name(ident)
        self._check_types()

    def _is_index(self, obj: Obj) -> bool:
        return any(obj.ident in entry.defn.index for entry in self.entries.values())

    def _tc_name(self, ident: str) -> str:
        base = kebab(ident)
        name, count = base, 2
        while name in self.tc_names.values():
            name, count = f"{base}-{count}", count + 1
        return name

    def _container(self, oid: tuple[int, ...]) -> dict:
        return self.containers.setdefault(oid, {"oid": oid, "scalars": [], "tables": [], "name": ""})

    def _check_types(self) -> None:
        """Resolve every type now, so that errors, warnings and imports are known before anything is written."""
        for obj in self.objects.values():
            if obj.ident not in self.entries and not obj.defn.syntax.seq_of:
                self.describe(obj.defn.syntax, obj.ident)
        for ident in self.tc_names:
            self.describe(self.mod.defs[ident].syntax, ident)
        for note in self.notifications:
            for ident in note.defn.objects:
                self.describe_obj(*self.find_object(ident, note.defn.line))
        for entry in self.entries.values():
            for ident in entry.defn.index:
                self.describe_obj(*self.find_object(ident, entry.defn.line))
            if entry.defn.augments:
                base_owner, base = self.find_object(entry.defn.augments, entry.defn.line)
                if base.ident not in base_owner.entries or base.oid[:-2] not in base_owner.containers:
                    raise self.fail(f"AUGMENTS of '{entry.ident}' does not name a table row", entry.defn.line)
                if base_owner is not self:
                    self.needs.add(base_owner.yang_module)

    # -- lookups

    def find_object(self, ident: str, line: int) -> tuple[Model, Obj]:
        if ident in self.objects:
            return self, self.objects[ident]
        source = self.mod.imports.get(ident)
        if source is not None and source[0] not in _BUILTIN_MODULES:
            other = self.loader.model(source[0])
            if ident in other.objects:
                return other, other.objects[ident]
        raise self.fail(f"unknown object '{ident}'", line)

    def lookup_type(self, name: str, line: int) -> tuple:
        """Where a type name comes from: ("base",), ("builtin",) or ("tc", model)."""
        defn = self.mod.defs.get(name)
        if defn is not None and defn.kind == "tc":
            return ("tc", self)
        source = self.mod.imports.get(name)
        if source is not None and source[0] not in _BUILTIN_MODULES:
            other = self.loader.model(source[0])
            if name in other.tc_names:
                return ("tc", other)
        if name in _BASE_TYPES:
            return ("base",)
        if name in _BUILTIN_TC:
            return ("builtin",)
        raise self.fail(f"unknown type '{name}'", line)

    def describe(self, syn: Syntax, ident: str) -> TypeInfo:
        """YANG type of a SYNTAX clause (RFC 6643 type table)."""
        ti = self._describe(syn, ident)
        self.needs |= ti.needs
        return ti

    def _describe(self, syn: Syntax, ident: str) -> TypeInfo:
        kind = self.lookup_type(syn.name, syn.line)
        rng, length = _fmt_ranges(syn.ranges), _fmt_ranges(syn.sizes)
        if kind[0] == "tc":
            owner = kind[1]
            yang = owner.tc_names[syn.name]
            needs = set()
            if owner is not self:
                yang = f"{{{owner.yang_module}}}:{yang}"
                needs.add(owner.yang_module)
            return TypeInfo(yang, syn.name, range=rng, length=length, needs=needs)
        if kind[0] == "builtin":
            yang, needs, fixed_range, fixed_length, enums = _BUILTIN_TC[syn.name]
            is_row = syn.name == "RowStatus"
            return TypeInfo(yang, syn.name, range=rng or fixed_range, length=length or fixed_length,
                            enums=list(enums or []), enum_map=is_row, rowstatus=is_row,
                            needs={needs} if needs else set())
        return self._describe_base(syn, ident, rng, length)

    def _describe_base(self, syn: Syntax, ident: str, rng: str, length: str) -> TypeInfo:
        name = syn.name
        if name == "INTEGER":
            if syn.enums:
                return TypeInfo("enumeration", "INTEGER", enums=list(syn.enums), enum_map=True)
            return TypeInfo("int32", "INTEGER", range=rng)
        if name == "BITS":
            return TypeInfo("bits", "BITS", bits=list(syn.bits))
        if name == "OCTET STRING":
            return TypeInfo("string", "OCTET STRING", length=length)
        yang, needs, keeps_range = _BASE_MAP[name]
        if name == "Opaque":
            self.warn(ident, "Opaque is converted to binary; its content is not decoded")
        return TypeInfo(yang, name, range=rng if keeps_range else "", needs={needs} if needs else set())

    def describe_obj(self, owner: Model, obj: Obj) -> TypeInfo:
        """Type of an object that may belong to another module (an index or a notification object)."""
        ti = owner.describe(obj.defn.syntax, obj.ident)
        if owner is not self:
            kind = owner.lookup_type(obj.defn.syntax.name, obj.defn.syntax.line)
            if kind[0] == "tc" and kind[1] is owner:
                ti.yang = f"{{{owner.yang_module}}}:{ti.yang}"
                ti.needs.add(owner.yang_module)
        self.needs |= ti.needs
        return ti

    def container_of(self, entry: Obj) -> str:
        return self.containers[entry.oid[:-2]]["name"]


# ---------------------------------------------------------------- rendering


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _sensitive(obj: Obj) -> bool:
    return bool(_SENSITIVE.search(kebab(obj.ident)))


def _type_lines(ti: TypeInfo, ind: int, resolve) -> list[str]:
    pad = " " * ind
    body: list[str] = []
    for name, value in ti.enums:
        body += [f"  enum {name} {{", f"    value {value};", "  }"]
    for name, value in ti.bits:
        body += [f"  bit {name} {{", f"    position {value};", "  }"]
    if ti.range:
        body.append(f"  range {_quote(ti.range)};")
    if ti.length:
        body.append(f"  length {_quote(ti.length)};")
    yang = resolve(ti.yang)
    if not body:
        return [f"{pad}type {yang};"]
    return [f"{pad}type {yang} {{"] + [pad + line for line in body] + [f"{pad}}}"]


class _Renderer:
    """Turns a built `Model` into YANG text lines and into the map structure."""

    def __init__(self, model: Model):
        self.model = model
        taken = {"snmpmap", "inet", "yang"}
        self.prefix = prefix_of(model.yang_module, taken)
        self.imports: dict[str, str] = {MAP_MODULE: MAP_PREFIX}
        used = taken | {self.prefix}
        for name in sorted(model.needs):
            if name == _YANG_TYPES:
                self.imports[name] = "yang"
            elif name == _INET_TYPES:
                self.imports[name] = "inet"
            else:
                self.imports[name] = prefix_of(name, used)
                used.add(self.imports[name])

    def resolve(self, yang: str) -> str:
        match = re.match(r"^\{(.+)\}:(.+)$", yang)
        return f"{self.imports[match.group(1)]}:{match.group(2)}" if match else yang

    def leaf(self, owner: Model, obj: Obj, ind: int) -> list[str]:
        ti = self.model.describe_obj(owner, obj)
        pad = " " * ind
        lines = [f"{pad}leaf {obj.name} {{", f"{pad}  snmpmap:oid {_quote(obj.dotted)};",
                 f"{pad}  snmpmap:smi-type {_quote(ti.smi)};"]
        if obj.access != "not-accessible":
            lines.append(f"{pad}  snmpmap:access {_quote(obj.access)};")
        if _sensitive(obj):
            lines.append(f"{pad}  snmpmap:sensitive \"true\";")
        if obj.access == "read-only":
            lines.append(f"{pad}  config false;")
        lines += _type_lines(ti, ind + 2, self.resolve)
        lines.append(f"{pad}}}")
        return lines

    def entry_leaves(self, entry: Obj) -> tuple[list[tuple[Model, Obj]], int]:
        """Key leaves in INDEX order, then the other readable columns by OID; and the number of keys."""
        keys = [self.model.find_object(ident, entry.defn.line) for ident in entry.defn.index]
        key_idents = {obj.ident for _m, obj in keys}
        rest = [(self.model, col) for col in sorted(self.model.columns.get(entry.ident, []), key=lambda o: o.oid)
                if col.ident not in key_idents and col.access not in _UNREADABLE]
        return keys + rest, len(keys)

    def rowstatus(self, entry: Obj) -> str:
        for col in sorted(self.model.columns.get(entry.ident, []), key=lambda o: o.oid):
            if self.model.describe(col.defn.syntax, col.ident).rowstatus:
                return col.dotted
        return ""

    def list_block(self, entry: Obj, ind: int) -> list[str]:
        pad = " " * ind
        leaves, nkeys = self.entry_leaves(entry)
        lines = [f"{pad}list {entry.name} {{", f"{pad}  snmpmap:oid {_quote(entry.dotted)};"]
        if self.rowstatus(entry):
            lines.append(f"{pad}  snmpmap:rowstatus {_quote(self.rowstatus(entry))};")
        if nkeys:
            lines.append(f"{pad}  key {_quote(' '.join(obj.name for _m, obj in leaves[:nkeys]))};")
        for owner, obj in leaves:
            lines += [""] + self.leaf(owner, obj, ind + 2)
        return lines + [f"{pad}}}"]

    def container(self, info: dict) -> list[str]:
        blocks = [self.leaf(self.model, obj, 4) for obj in info["scalars"] if obj.access not in _UNREADABLE]
        blocks += [self.list_block(entry, 4) for entry in info["tables"]]
        lines = [f"  container {info['name']} {{"]
        for pos, block in enumerate(blocks):
            lines += ([""] if pos else []) + block
        return lines + ["  }"]

    def augment_path(self, entry: Obj) -> tuple[str, str]:
        """The augment argument (with prefixes) and the map path (with module names)."""
        owner, base = self.model.find_object(entry.defn.augments, entry.defn.line)
        container = owner.container_of(base)
        prefix = self.prefix if owner is self.model else self.imports[owner.yang_module]
        return f"/{prefix}:{container}/{prefix}:{base.name}", f"/{owner.yang_module}:{container}/{base.name}"

    def augment(self, entry: Obj) -> list[str]:
        lines = [f"  augment {_quote(self.augment_path(entry)[0])} {{", f"    snmpmap:oid {_quote(entry.dotted)};"]
        for owner, obj in self.entry_leaves(entry)[0]:
            lines += [""] + self.leaf(owner, obj, 4)
        return lines + ["  }"]

    def notification(self, note: Obj) -> list[str]:
        lines = [f"  notification {note.name} {{", f"    snmpmap:oid {_quote(note.dotted)};"]
        for ident in note.defn.objects:
            owner, obj = self.model.find_object(ident, note.defn.line)
            lines.append(f"    leaf {obj.name} {{")
            lines += _type_lines(self.model.describe_obj(owner, obj), 6, self.resolve)
            lines.append("    }")
        return lines + ["  }"]

    def typedef(self, ident: str) -> list[str]:
        model = self.model
        tc = model.mod.defs[ident]
        lines = [f"  typedef {model.tc_names[ident]} {{"]
        if tc.display_hint:
            lines.append(f"    snmpmap:display-hint {_quote(tc.display_hint)};")
        lines += _type_lines(model.describe(tc.syntax, ident), 4, self.resolve)
        return lines + ["  }"]


def render_yang(model: Model) -> str:
    """Render the YANG text of a built model."""
    rend = _Renderer(model)
    mod = model.mod
    identity = next((d for d in mod.defs.values() if d.kind == "identity"), None)
    description = _clean_text(identity.description) if identity and identity.description else ""
    description = description or REVISION_NOTE.format(mib=mod.name)
    lines = [f"module {model.yang_module} {{", "  yang-version 1.1;",
             f"  namespace \"urn:nos:snmp:{model.yang_module}\";", f"  prefix {rend.prefix};", ""]
    for name in sorted(rend.imports):
        lines += [f"  import {name} {{", f"    prefix {rend.imports[name]};", "  }", ""]
    lines += ["  description", f"    \"{description}\";", ""]
    revision = _revision(identity.last_updated) if identity else ""
    if revision:
        lines += [f"  revision {revision} {{", "    description",
                  f"      \"{REVISION_NOTE.format(mib=mod.name)}\";", "  }", ""]
    blocks = [rend.typedef(i) for i in sorted(model.tc_names, key=lambda i: model.tc_names[i])]
    blocks += [rend.container(info) for _oid, info in sorted(model.containers.items())
               if any(o.access not in _UNREADABLE for o in info["scalars"]) or info["tables"]]
    blocks += [rend.augment(e) for e in model.augments]
    blocks += [rend.notification(n) for n in model.notifications]
    for pos, block in enumerate(blocks):
        lines += ([""] if pos else []) + block
    while lines[-1] == "":
        lines.pop()
    return "\n".join(lines + ["}"]) + "\n"


def render_map(model: Model) -> dict:
    """Build the `*.map.json` structure (see the contract, format of the SNMP map file)."""
    rend = _Renderer(model)
    nodes: list[tuple[tuple[int, ...], dict]] = []

    def column(owner: Model, obj: Obj) -> dict:
        ti = model.describe_obj(owner, obj)
        item = {"leaf": obj.name, "oid": obj.dotted, "smi_type": ti.smi, "access": obj.access,
                "sensitive": _sensitive(obj)}
        if obj.access == "read-only":
            item["state"] = True
        if ti.enum_map:
            item["enum"] = {name: value for name, value in ti.enums}
        return item

    for oid, info in model.containers.items():
        scalars = [obj for obj in info["scalars"] if obj.access not in _UNREADABLE]
        if scalars:
            nodes.append((oid, {"path": f"/{model.yang_module}:{info['name']}", "kind": "scalars",
                                "oid": _dotted(oid), "columns": [column(model, o) for o in scalars]}))
        for entry in info["tables"]:
            leaves, nkeys = rend.entry_leaves(entry)
            node = {"path": f"/{model.yang_module}:{info['name']}/{entry.name}", "kind": "table",
                    "oid": entry.dotted, "index": [obj.name for _m, obj in leaves[:nkeys]]}
            if rend.rowstatus(entry):
                node["rowstatus"] = rend.rowstatus(entry)
            node["columns"] = [column(owner, obj) for owner, obj in leaves]
            nodes.append((entry.oid, node))
    for entry in model.augments:
        owner, base = model.find_object(entry.defn.augments, entry.defn.line)
        index = [owner.find_object(i, base.defn.line)[1].name for i in base.defn.index]
        nodes.append((entry.oid, {"path": rend.augment_path(entry)[1], "kind": "table", "oid": entry.dotted,
                                  "index": index,
                                  "columns": [column(o, obj) for o, obj in rend.entry_leaves(entry)[0]]}))
    notifications = [
        {"name": note.name, "oid": note.dotted, "kind": "event", "severity": "indeterminate",
         "payload": [model.find_object(i, note.defn.line)[1].dotted for i in note.defn.objects]}
        for note in model.notifications]
    return {"format": 1, "mib": model.mod.name, "yang_module": model.yang_module,
            "nodes": [node for _oid, node in sorted(nodes, key=lambda pair: pair[0])],
            "notifications": notifications}


# ---------------------------------------------------------------- files


def write_text(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def write_map_module(out_yang_dir: str) -> str:
    """Write the extension module `nos-snmp-map.yang` once; an existing file is left untouched."""
    path = os.path.join(out_yang_dir, MAP_MODULE + ".yang")
    if not os.path.exists(path):
        write_text(path, MAP_MODULE_TEXT)
    return path


def write_model(model: Model, out_yang_dir: str, out_map_path: str) -> tuple[str, str]:
    """Write the YANG module and the map file of a built model."""
    yang_text = render_yang(model)
    map_text = json.dumps(render_map(model), indent=2) + "\n"
    yang_path = os.path.join(out_yang_dir, model.yang_module + ".yang")
    write_map_module(out_yang_dir)
    write_text(yang_path, yang_text)
    write_text(out_map_path, map_text)
    return yang_path, out_map_path


def convert_mib(
    mib_path: str, out_yang_dir: str, out_map_path: str, module_name: str | None = None,
    mib_dirs: list[str] | None = None, warnings: list[str] | None = None,
) -> tuple[str, str]:
    """Convert the MIB file `mib_path`; return the written `(yang_file, map_file)` paths.

    Imported MIBs are read from the directory of `mib_path`, then from `mib_dirs`. `module_name` overrides the
    YANG module name (default: the MIB name in lower case). Warnings are appended to `warnings`.
    """
    loader = Loader([os.path.dirname(os.path.abspath(mib_path))] + list(mib_dirs or []))
    model = Model(loader, loader.read(mib_path), module_name)
    if warnings is not None:
        warnings.extend(model.warnings)
    return write_model(model, out_yang_dir, out_map_path)
