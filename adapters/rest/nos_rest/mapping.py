"""Load and validate the REST correspondence file (`mappings/*.yaml`) (WP1122).

The file is plain data (PyYAML safe loading, no alias). Every refusal is a `ValidationFailed` that names the
offending key, variable, path or leaf and never repeats a value that could be a secret. This module plans
requests and converts JSON; it does not talk to the network (HTTP, authentication and paging are WP1123).
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import yaml

from nos_adapter.errors import ValidationFailed
from nos_adapter.types import Change, ChangeOp
from nos_rest.pointer import get_pointer, parse_pointer, show_text
from nos_rest.templates import (
    VARIABLE,
    exceeds_depth,
    parse_instance_path,
    plain_path,
    render_body,
    render_header,
    render_url,
)

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_DEPTH = 100
MAX_FILE_BYTES = 1024 * 1024

METHODS = ("GET", "PUT", "PATCH", "POST", "DELETE")
AUTHS = ("none", "basic", "bearer", "oauth2_client_credentials")
ROLLBACKS = ("inverse", "snapshot", "none")
PAGING_STYLES = ("link_header", "cursor", "offset")
FINGERPRINT_SOURCES = ("etag", "header", "body_pointer", "hash")
NOTIFICATION_STYLES = ("poll", "sse")
LEAF_TYPES = ("string", "number", "boolean", "enum")
OPERATION_NAMES = ("list", "get", "create", "replace", "update", "delete")

_TOP_KEYS = ("auth", "resources", "pagination", "fingerprint", "state", "actions", "notifications", "rollback")
_OPERATION_KEYS = ("method", "url", "body", "read_pointer", "write_pointer", "headers", "success_codes")
_LEAF_KEYS = ("pointer", "type", "required", "values")
_PAGING_KEYS = (
    "style", "items_pointer", "next_pointer", "total_pointer", "cursor_param", "offset_param", "limit_param",
    "page_size",
)
_FINGERPRINT_KEYS = ("source", "url", "header", "pointer")
_NOTIFICATION_KEYS = ("style", "interval_s", "url", "read_pointer")
_CHANGE_OPERATIONS = {
    ChangeOp.CREATE: "create",
    ChangeOp.MERGE: "update",
    ChangeOp.REPLACE: "replace",
    ChangeOp.DELETE: "delete",
    ChangeOp.REMOVE: "delete",
}
_FORBIDDEN_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "host", "content-length", "transfer-encoding", "connection"}
)

_PATH = re.compile(r"/[A-Za-z_][A-Za-z0-9_.-]*:[A-Za-z_][A-Za-z0-9_.-]*(?:/[A-Za-z_][A-Za-z0-9_.-]*)*")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
_PARAM_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_INTEGER = re.compile(r"-?[0-9]{1,18}")
_NUMBER = re.compile(r"-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")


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
class Leaf:
    """One YANG leaf of a resource: JSON pointer, type, whether it is required, enum table."""

    pointer: str
    type: str = "string"
    required: bool = False
    values: dict[str, Any] = field(default_factory=dict)


@dataclass
class Resource:
    """A YANG path mapped to operations named `list`, `get`, `create`, `replace`, `update`, `delete`.

    `key` lists the key leaves of a list and `leaves` maps each leaf name to a `Leaf` (both optional).
    An action has the single operation `call`.
    """

    path: str
    operations: dict[str, Operation] = field(default_factory=dict)
    key: list[str] = field(default_factory=list)
    leaves: dict[str, Leaf] = field(default_factory=dict)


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


@dataclass(repr=False)
class RestRequest:
    """One planned HTTP request. Its `repr` hides the URL, the headers and the body."""

    method: str
    url: str
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    success_codes: list[int] = field(default_factory=lambda: [200])

    def __repr__(self) -> str:
        return f"RestRequest(method={self.method!r}, body=<{len(self.body)} bytes>)"


# ---------------------------------------------------------------- loading and validation


class _SafeNoAliasLoader(yaml.SafeLoader):
    """Safe loader that refuses aliases (no expansion bomb)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise yaml.YAMLError("alias")
        return super().compose_node(parent, index)


def load_mapping(path: str) -> RestMapping:
    """Read and validate the YAML file at `path`."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except (OSError, TypeError, ValueError):
        raise ValidationFailed(f"cannot read the mapping file {show_text(path)!r}") from None
    if len(data) > MAX_FILE_BYTES:
        raise ValidationFailed(f"mapping file is larger than {MAX_FILE_BYTES} bytes")
    try:
        raw = yaml.load(data.decode("utf-8"), Loader=_SafeNoAliasLoader)  # noqa: S506 (safe loader subclass)
    except (yaml.YAMLError, UnicodeDecodeError, RecursionError, ValueError):
        raise ValidationFailed("mapping file is not valid YAML") from None
    return validate_mapping(raw)


def validate_mapping(raw: dict[str, Any]) -> RestMapping:
    """Validate an already parsed mapping and return it typed."""
    try:
        return _validate(raw)
    except ValidationFailed:
        raise
    except (RecursionError, TypeError, ValueError, KeyError, AttributeError, IndexError):
        raise ValidationFailed("mapping: malformed content") from None


def _dict(value: Any, where: str) -> dict[Any, Any]:
    if not isinstance(value, dict):
        raise ValidationFailed(f"{where}: must be a mapping of keys")
    return value


def _list(value: Any, where: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValidationFailed(f"{where}: must be a list")
    return value


def _only(data: dict[Any, Any], allowed: tuple[str, ...] | set[str], where: str) -> None:
    for key in data:
        if not isinstance(key, str) or key not in allowed:
            raise ValidationFailed(f"{where}: unknown key {show_text(key)!r}")


def _choice(value: Any, allowed: tuple[str, ...], where: str) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise ValidationFailed(f"{where}: {show_text(value)!r} is not one of {', '.join(allowed)}")
    return value


def _pointer(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ValidationFailed(f"{where}: pointer must be a string")
    parse_pointer(value)
    return value


def _check_path(value: Any, where: str) -> str:
    if not isinstance(value, str) or _PATH.fullmatch(value) is None:
        raise ValidationFailed(
            f"{where}: path {show_text(value)!r} must look like /module:name/child (first step qualified)"
        )
    return value


def _validate(raw: Any) -> RestMapping:
    top = _dict(raw, "mapping")
    _only(top, _TOP_KEYS, "mapping")
    mapping = RestMapping()
    mapping.auth = _choice(top.get("auth", "none"), AUTHS, "auth")
    mapping.rollback = _choice(top.get("rollback", "inverse"), ROLLBACKS, "rollback")
    mapping.resources = [_resource(item, "resources", ("path", "key", "leaves") + OPERATION_NAMES)
                         for item in _list(top.get("resources"), "resources")]
    mapping.state = [_resource(item, "state", ("path", "key", "leaves", "list", "get"))
                     for item in _list(top.get("state"), "state")]
    mapping.actions = [_action(item) for item in _list(top.get("actions"), "actions")]
    seen: set[str] = set()
    for resource in mapping.resources + mapping.state + mapping.actions:
        if resource.path in seen:
            raise ValidationFailed(f"path {resource.path} is declared twice")
        seen.add(resource.path)
    _check_templates(mapping)
    mapping.pagination = _pagination(top.get("pagination"))
    mapping.fingerprint = _fingerprint(top.get("fingerprint"))
    mapping.notifications = _notifications(top.get("notifications"))
    return mapping


def _resource(item: Any, kind: str, allowed: tuple[str, ...]) -> Resource:
    data = _dict(item, kind)
    path = _check_path(data.get("path"), kind)
    where = f"{kind} {path}"
    _only(data, allowed, where)
    resource = Resource(path=path)
    resource.leaves = _leaves(data.get("leaves"), where)
    resource.key = _key(data.get("key"), resource.leaves, where)
    for name in OPERATION_NAMES:
        if name in data:
            resource.operations[name] = _operation(_dict(data[name], f"{where} {name}"), f"{where} {name}")
    return resource


def _action(item: Any) -> Resource:
    data = _dict(item, "actions")
    path = _check_path(data.get("path"), "actions")
    where = f"actions {path}"
    _only(data, ("path",) + _OPERATION_KEYS, where)
    spec = {name: value for name, value in data.items() if name != "path"}
    return Resource(path=path, operations={"call": _operation(spec, where)})


def _leaves(value: Any, where: str) -> dict[str, Leaf]:
    if value is None:
        return {}
    leaves: dict[str, Leaf] = {}
    for name, spec in _dict(value, f"{where} leaves").items():
        if not isinstance(name, str) or _NAME.fullmatch(name) is None:
            raise ValidationFailed(f"{where}: leaf name {show_text(name)!r} is not valid")
        label = f"{where} leaf {name}"
        data = _dict(spec, label)
        _only(data, _LEAF_KEYS, label)
        leaf = Leaf(pointer=_pointer(data.get("pointer"), f"{label} pointer"))
        leaf.type = _choice(data.get("type", "string"), LEAF_TYPES, f"{label} type")
        leaf.required = data.get("required", False)
        if not isinstance(leaf.required, bool):
            raise ValidationFailed(f"{label}: required must be true or false")
        leaf.values = _enum_values(data.get("values"), leaf.type, label)
        leaves[name] = leaf
    return leaves


def _json_scalar(value: Any) -> bool:
    return isinstance(value, (str, bool)) or (isinstance(value, (int, float)) and math.isfinite(value))


def _enum_values(value: Any, leaf_type: str, label: str) -> dict[str, Any]:
    if leaf_type != "enum":
        if value is not None:
            raise ValidationFailed(f"{label}: values is only for the enum type")
        return {}
    table = _dict(value, f"{label} values") if value is not None else {}
    if not table:
        raise ValidationFailed(f"{label}: an enum needs a non-empty values table")
    seen: list[Any] = []
    for name, json_value in table.items():
        if not isinstance(name, str) or not name or len(name) > 128 or not name.isprintable():
            raise ValidationFailed(f"{label}: enum name {show_text(name)!r} is not valid")
        if not _json_scalar(json_value) or any(_same_json(json_value, other) for other in seen):
            raise ValidationFailed(f"{label}: enum value of {show_text(name)!r} is not a distinct JSON scalar")
        seen.append(json_value)
    return dict(table)


def _key(value: Any, leaves: dict[str, Leaf], where: str) -> list[str]:
    if value is None:
        return []
    names = [value] if isinstance(value, str) else value
    if not isinstance(names, list) or not names:
        raise ValidationFailed(f"{where}: key must be a leaf name or a list of leaf names")
    for name in names:
        if not isinstance(name, str) or name not in leaves:
            raise ValidationFailed(f"{where}: key {show_text(name)!r} is not a declared leaf")
    if len(set(names)) != len(names):
        raise ValidationFailed(f"{where}: a key leaf is listed twice")
    return list(names)


def _operation(data: dict[Any, Any], where: str) -> Operation:
    _only(data, _OPERATION_KEYS, where)
    method = data.get("method")
    if not isinstance(method, str) or method not in METHODS:
        raise ValidationFailed(f"{where}: method {show_text(method)!r} is not one of {', '.join(METHODS)}")
    url = data.get("url")
    _check_url_literal(url, where)
    body = data.get("body", "")
    if not isinstance(body, str) or len(body) > 65536:
        raise ValidationFailed(f"{where}: body must be a string of at most 65536 characters")
    operation = Operation(method=method, url=url, body=body)
    operation.read_pointer = _pointer(data.get("read_pointer", ""), f"{where} read_pointer")
    operation.write_pointer = _pointer(data.get("write_pointer", ""), f"{where} write_pointer")
    operation.headers = _headers(data.get("headers"), where)
    codes = data.get("success_codes", [200])
    if (
        not isinstance(codes, list)
        or not 0 < len(codes) <= 20
        or any(isinstance(c, bool) or not isinstance(c, int) or not 100 <= c <= 599 for c in codes)
    ):
        raise ValidationFailed(f"{where}: success_codes must be a short list of HTTP status codes")
    operation.success_codes = list(codes)
    return operation


def _check_url_literal(url: Any, where: str) -> None:
    """A URL template starts with `{base_url}` so that a mapping cannot send a request to another host."""
    if not isinstance(url, str) or not 0 < len(url) <= 2048:
        raise ValidationFailed(f"{where}: url must be a template of at most 2048 characters")
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in url):
        raise ValidationFailed(f"{where}: url must not hold a space or a control character")
    rest = url[len("{base_url}") :]
    if not url.startswith("{base_url}") or (rest and rest[0] not in "/?"):
        raise ValidationFailed(f"{where}: url must start with {{base_url}} followed by '/' or '?'")


def _headers(value: Any, where: str) -> dict[str, str]:
    if value is None:
        return {}
    data = _dict(value, f"{where} headers")
    if len(data) > 32:
        raise ValidationFailed(f"{where}: too many headers")
    headers: dict[str, str] = {}
    for name, text in data.items():
        if not isinstance(name, str) or _HEADER_NAME.fullmatch(name) is None:
            raise ValidationFailed(f"{where}: header name {show_text(name)!r} is not valid")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise ValidationFailed(f"{where}: header {name} is set by the adapter and cannot be declared")
        if not isinstance(text, str) or len(text) > 1024 or any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
            raise ValidationFailed(f"{where}: value of header {name} is not valid")
        headers[name] = text
    return headers


def _check_templates(mapping: RestMapping) -> None:
    """Check the variables of the templates of every typed resource (one with `key` or `leaves`)."""
    by_path = {r.path: r for r in mapping.resources + mapping.state}
    for resource in mapping.resources + mapping.state:
        if not resource.key and not resource.leaves:
            continue
        names = set(resource.leaves)
        steps = resource.path.split("/")[1:]
        for count in range(1, len(steps)):
            parent = by_path.get("/" + "/".join(steps[:count]))
            if parent is not None:
                names.update(parent.key)
        for op_name, operation in resource.operations.items():
            where = f"{resource.path} {op_name}"
            _check_variables(operation.url, names | {"base_url"}, where, "url", strict_braces=True)
            _check_variables(operation.body, names, where, "body", strict_braces=False)
            for header, text in operation.headers.items():
                _check_variables(text, names, where, f"header {header}", strict_braces=True)


def _check_variables(text: str, allowed: set[str], where: str, part: str, *, strict_braces: bool) -> None:
    matches = list(VARIABLE.finditer(text))
    for match in matches:
        if match.group(1) not in allowed:
            raise ValidationFailed(f"{where}: unknown variable {match.group(1)!r} in {part}")
    starts = {m.start() for m in matches}
    for index, char in enumerate(text):
        if char != "{" or index in starts:
            continue
        if strict_braces:
            raise ValidationFailed(f"{where}: unexpected brace text in {part}")
        rest = text[index + 1 :].lstrip()
        if not rest or rest[0] not in '"}':
            raise ValidationFailed(f"{where}: unexpected brace text in {part}")


def _template_url(value: Any, where: str) -> str:
    _check_url_literal(value, where)
    _check_variables(value, {"base_url"}, where, "url", strict_braces=True)
    return value


def _paging_value(name: str, value: Any, where: str) -> Any:
    if name.endswith("_pointer"):
        return _pointer(value, f"{where} {name}")
    if name == "page_size":
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 10000:
            raise ValidationFailed(f"{where}: page_size must be an integer from 1 to 10000")
        return value
    if not isinstance(value, str) or _PARAM_NAME.fullmatch(value) is None:
        raise ValidationFailed(f"{where}: {name} must be a short parameter name")
    return value


def _pagination(value: Any) -> Pagination:
    if value is None:
        return Pagination()
    data = _dict(value, "pagination")
    _only(data, _PAGING_KEYS, "pagination")
    paging = Pagination(style=_choice(data.get("style", ""), ("",) + PAGING_STYLES, "pagination style"))
    paging.options = {k: _paging_value(k, v, "pagination") for k, v in data.items() if k != "style"}
    return paging


def _fingerprint(value: Any) -> FingerprintSpec:
    if value is None:
        return FingerprintSpec()
    data = _dict(value, "fingerprint")
    _only(data, _FINGERPRINT_KEYS, "fingerprint")
    spec = FingerprintSpec(source=_choice(data.get("source", "hash"), FINGERPRINT_SOURCES, "fingerprint source"))
    if "url" in data:
        spec.options["url"] = _template_url(data["url"], "fingerprint")
    if "header" in data:
        header = data["header"]
        if not isinstance(header, str) or _HEADER_NAME.fullmatch(header) is None:
            raise ValidationFailed("fingerprint: header is not a valid header name")
        spec.options["header"] = header
    if "pointer" in data:
        spec.options["pointer"] = _pointer(data["pointer"], "fingerprint pointer")
    needed = {"header": "header", "body_pointer": "pointer"}.get(spec.source)
    if needed is not None and needed not in spec.options:
        raise ValidationFailed(f"fingerprint: source {spec.source} needs the key {needed}")
    return spec


def _notifications(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    data = _dict(value, "notifications")
    _only(data, _NOTIFICATION_KEYS, "notifications")
    if not data:
        return {}
    style = data.get("style")
    if style not in NOTIFICATION_STYLES:
        raise ValidationFailed(f"notifications: style {show_text(style)!r} is not supported (poll, sse)")
    result: dict[str, Any] = {"style": style}
    if "interval_s" in data:
        interval = data["interval_s"]
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not 1 <= interval <= 86400:
            raise ValidationFailed("notifications: interval_s must be a number from 1 to 86400")
        result["interval_s"] = interval
    if "url" in data:
        result["url"] = _template_url(data["url"], "notifications")
    if "read_pointer" in data:
        result["read_pointer"] = _pointer(data["read_pointer"], "notifications read_pointer")
    return result


def validate_base_url(base_url: str, allow_insecure_http: bool = False) -> str:
    """Return the checked base URL without trailing slash; `https` only unless `allow_insecure_http`."""
    if not isinstance(base_url, str) or not 0 < len(base_url) <= 2048:
        raise ValidationFailed("base_url must be a URL of at most 2048 characters")
    if any(not 0x21 <= ord(c) <= 0x7E or c == "\\" for c in base_url):
        raise ValidationFailed("base_url must be ASCII without space, control character or backslash")
    try:
        parts = urlsplit(base_url)
        parts.port  # noqa: B018 (raises ValueError for a bad port)
    except ValueError:
        raise ValidationFailed("base_url is not a valid URL") from None
    allowed = ("https", "http") if allow_insecure_http else ("https",)
    if parts.scheme not in allowed:
        raise ValidationFailed("base_url must use https" + ("" if allow_insecure_http else " (http is refused)"))
    if not parts.hostname or "@" in parts.netloc:
        raise ValidationFailed("base_url needs a host and no credentials")
    if parts.query or parts.fragment or "?" in base_url or "#" in base_url:
        raise ValidationFailed("base_url must not hold a query or a fragment")
    return base_url.rstrip("/")


# ---------------------------------------------------------------- lookup and conversions


def _find(mapping: RestMapping, path: str, lists: tuple[str, ...] = ("resources", "state", "actions")) -> Resource:
    if isinstance(path, str) and "[" in path:
        path = plain_path(parse_instance_path(path))
    for name in lists:
        for resource in getattr(mapping, name):
            if resource.path == path:
                return resource
    raise ValidationFailed(f"no resource for path {show_text(path)}")


def _same_json(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left == right
    if isinstance(left, str) or isinstance(right, str):
        return isinstance(left, str) and isinstance(right, str) and left == right
    return left == right


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _leaf_of(resource: Resource, leaf: str) -> Leaf:
    found = resource.leaves.get(leaf) if isinstance(leaf, str) else None
    if found is None:
        raise ValidationFailed(f"{resource.path}: unknown leaf {show_text(leaf)!r}")
    return found


def _to_yang(name: str, spec: Leaf, value: Any) -> Any:
    if spec.type == "string" and isinstance(value, str):
        return value
    if spec.type == "number" and _is_number(value):
        return value
    if spec.type == "boolean" and isinstance(value, bool):
        return value
    if spec.type == "enum":
        for yang_name, json_value in spec.values.items():
            if _same_json(json_value, value):
                return yang_name
    raise ValidationFailed(f"leaf {name}: the JSON value is not a valid {spec.type}")


def _to_json(name: str, spec: Leaf, value: Any) -> Any:
    if spec.type == "string" and isinstance(value, str):
        return value
    if spec.type == "number" and _is_number(value):
        return value
    if spec.type == "boolean" and isinstance(value, bool):
        return value
    if spec.type == "enum" and isinstance(value, str) and value in spec.values:
        return spec.values[value]
    raise ValidationFailed(f"leaf {name}: the value is not a valid {spec.type}")


def convert_to_yang(mapping: RestMapping, path: str, leaf: str, json_value: Any) -> Any:
    """Convert a JSON value of `leaf` into its YANG-side value (an enum becomes its YANG name)."""
    return _to_yang(leaf, _leaf_of(_find(mapping, path), leaf), json_value)


def convert_to_json(mapping: RestMapping, path: str, leaf: str, value: Any) -> Any:
    """Convert a YANG-side value of `leaf` into the JSON value of the service."""
    return _to_json(leaf, _leaf_of(_find(mapping, path), leaf), value)


def _json_variables(resource: Resource, variables: dict[str, Any]) -> dict[str, Any]:
    """Convert the leaves among `variables` to JSON values; other variables go through unchanged."""
    result: dict[str, Any] = {}
    for name, value in variables.items():
        spec = resource.leaves.get(name) if isinstance(name, str) else None
        result[name] = value if spec is None else _to_json(name, spec, value)
    return result


# ---------------------------------------------------------------- requests


def build_request(
    mapping: RestMapping, path: str, operation: str, base_url: str, variables: dict[str, Any]
) -> RestRequest:
    """Plan the request of `operation` on the resource at `path`; leaf variables are converted to JSON."""
    resource = _find(mapping, path)
    spec = resource.operations.get(operation) if isinstance(operation, str) else None
    if spec is None:
        raise ValidationFailed(f"{resource.path}: operation {show_text(operation)!r} is not declared")
    values = _json_variables(resource, variables)
    return RestRequest(
        method=spec.method,
        url=render_url(spec.url, base_url.rstrip("/"), values),
        body=render_body(spec.body, values) if spec.body else b"",
        headers={name: render_header(text, values) for name, text in spec.headers.items()},
        success_codes=list(spec.success_codes),
    )


def _decode(body: bytes, max_bytes: int, max_depth: int) -> Any:
    """Parse an external JSON response with a size and a depth limit."""
    if not isinstance(body, (bytes, bytearray)):
        raise ValidationFailed("response body must be bytes")
    if len(body) > max_bytes:
        raise ValidationFailed(f"response is larger than {max_bytes} bytes")
    try:
        document = json.loads(bytes(body), parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ValidationFailed("response is not valid JSON") from None
    if exceeds_depth(document, max_depth):
        raise ValidationFailed(f"response is nested more than {max_depth} levels")
    return document


def _reject_constant(_name: str) -> Any:
    raise ValueError("constant")


def _read_leaves(resource: Resource, node: Any) -> dict[str, Any]:
    if not isinstance(node, dict):
        raise ValidationFailed(f"{resource.path}: the JSON element is not an object")
    entry: dict[str, Any] = {}
    for name, spec in resource.leaves.items():
        try:
            value = get_pointer(node, spec.pointer)
        except ValidationFailed:
            if spec.required or name in resource.key:
                raise ValidationFailed(f"{resource.path}: required leaf {name} is missing") from None
            continue
        entry[name] = _to_yang(name, spec, value)
    return entry


def parse_list_response(
    mapping: RestMapping,
    path: str,
    body: bytes,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_RESPONSE_DEPTH,
) -> list[dict[str, Any]]:
    """Parse the answer of a `list` operation into one dict of YANG values per entry."""
    resource = _find(mapping, path)
    operation = resource.operations.get("list")
    if operation is None:
        raise ValidationFailed(f"{resource.path}: operation 'list' is not declared")
    document = _decode(body, max_bytes, max_depth)
    items = get_pointer(document, operation.read_pointer)
    if not isinstance(items, list):
        raise ValidationFailed(f"{resource.path}: {show_text(operation.read_pointer)} is not an array")
    return [_read_leaves(resource, item) for item in items]


def parse_container_response(
    mapping: RestMapping,
    path: str,
    body: bytes,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    max_depth: int = MAX_RESPONSE_DEPTH,
) -> dict[str, Any]:
    """Parse the answer of a `get` operation into a dict of YANG values."""
    resource = _find(mapping, path)
    operation = resource.operations.get("get")
    if operation is None:
        raise ValidationFailed(f"{resource.path}: operation 'get' is not declared")
    document = _decode(body, max_bytes, max_depth)
    return _read_leaves(resource, get_pointer(document, operation.read_pointer))


# ---------------------------------------------------------------- diff


def _key_value(resource: Resource | None, name: str, text: str) -> Any:
    """YANG-side value of a key predicate text, typed after its leaf."""
    spec = resource.leaves.get(name) if resource is not None else None
    if spec is None or spec.type in ("string", "enum"):
        return text
    if spec.type == "boolean" and text in ("true", "false"):
        return text == "true"
    if spec.type == "number" and _NUMBER.fullmatch(text):
        return int(text) if _INTEGER.fullmatch(text) else float(text)
    raise ValidationFailed(f"key {name}: the text is not a valid {spec.type}")


def _change_variables(mapping: RestMapping, steps: list[tuple[str, dict[str, str]]], resource: Resource,
                      value_json: str) -> dict[str, Any]:
    variables: dict[str, Any] = {}
    if value_json:
        try:
            value = _decode(value_json.encode("utf-8"), MAX_RESPONSE_BYTES, MAX_RESPONSE_DEPTH)
        except UnicodeEncodeError:
            raise ValidationFailed(f"{resource.path}: the change value is not valid UTF-8") from None
        # NOS encodes a list entry as RFC 7951 does: an array holding that one entry.
        if isinstance(value, list) and len(value) == 1 and steps and steps[-1][1]:
            value = value[0]
        if not isinstance(value, dict):
            raise ValidationFailed(f"{resource.path}: the change value must be a JSON object")
        typed = bool(resource.leaves)
        for name, item in value.items():
            short = name.rsplit(":", 1)[-1]
            if short in resource.leaves or not typed:
                variables[short] = item
    for count, (_name, keys) in enumerate(steps, start=1):
        try:
            owner: Resource | None = _find(mapping, "/" + "/".join(n for n, _k in steps[:count]), ("resources",))
        except ValidationFailed:
            owner = None
        for name, text in keys.items():
            variables[name] = _key_value(owner, name, text)
    return variables


def _plan_order(change: Change) -> tuple[Any, ...]:
    steps = parse_instance_path(change.path)
    is_delete = change.op in (ChangeOp.DELETE, ChangeOp.REMOVE)
    depth = len(steps)
    return (1 if is_delete else 0, -depth if is_delete else depth, change.path, int(change.op), change.value_json)


def _identity(steps: list[tuple[str, dict[str, str]]]) -> tuple[Any, ...]:
    return tuple((name, tuple(sorted(keys.items()))) for name, keys in steps)


def _parent_path(path: str, steps: list[tuple[str, dict[str, str]]]) -> str:
    """The instance identifier of the node that holds the last step of `path`."""
    wanted = _identity(steps[:-1])
    cut = path.rfind("/")
    while cut > 0:
        try:
            if _identity(parse_instance_path(path[:cut])) == wanted:
                return path[:cut]
        except ValidationFailed:
            pass
        cut = path.rfind("/", 0, cut)
    raise ValidationFailed("malformed instance identifier")


def _desired_node(desired: dict[str, Any] | None, steps: list[tuple[str, dict[str, str]]]) -> dict[str, Any]:
    node: Any = desired
    for name, keys in steps:
        short = name.rsplit(":", 1)[-1]
        found = None
        if isinstance(node, dict):
            found = next((v for k, v in node.items() if k.rsplit(":", 1)[-1] == short), None)
        if keys and isinstance(found, list):
            found = next(
                (
                    item
                    for item in found
                    if isinstance(item, dict) and all(str(item.get(k)) == v for k, v in keys.items())
                ),
                None,
            )
        node = found
    if not isinstance(node, dict):
        raise ValidationFailed("a leaf change needs the wanted configuration of its entry, which was not given")
    return node


def lift_leaf_changes(mapping: RestMapping, changes: list[Change], desired: dict[str, Any] | None) -> list[Change]:
    """Turn the changes of single leaves into one `replace` of the entry that holds them.

    A service updates a whole resource, not one field, so a leaf change is sent as the wanted entry. A leaf
    change under an entry that is itself created, replaced or deleted by the same diff is absorbed by it.
    """
    parsed = [(change, parse_instance_path(change.path)) for change in changes]
    entries = {_identity(steps) for _change, steps in parsed if any(r.path == plain_path(steps) for r in mapping.resources)}
    result: list[Change] = []
    lifted: dict[tuple[Any, ...], Change] = {}
    for change, steps in parsed:
        parent = steps[:-1]
        owner = next((r for r in mapping.resources if parent and r.path == plain_path(parent)), None)
        leaf = steps[-1][0].rsplit(":", 1)[-1]
        if any(r.path == plain_path(steps) for r in mapping.resources) or owner is None or leaf not in owner.leaves:
            result.append(change)
            continue
        key = _identity(parent)
        if key in entries or key in lifted:
            continue
        node = _desired_node(desired, parent)
        lifted[key] = Change(_parent_path(change.path, steps), ChangeOp.REPLACE, json.dumps(node), change.order)
        result.append(lifted[key])
    return result


def diff_to_requests(mapping: RestMapping, changes: list[Change], base_url: str) -> list[RestRequest]:
    """Plan the requests of a diff: creations and updates parents first, deletions children first.

    Ties are broken by the path text, so the result does not depend on the order of `changes`.
    """
    requests: list[RestRequest] = []
    for change in sorted(changes, key=_plan_order):
        operation = _CHANGE_OPERATIONS.get(change.op)
        if operation is None:
            raise ValidationFailed(f"change on {show_text(plain_path(parse_instance_path(change.path)))}: unsupported operation")
        steps = parse_instance_path(change.path)
        resource = _find(mapping, plain_path(steps), ("resources",))
        value_json = "" if operation == "delete" else change.value_json
        variables = _change_variables(mapping, steps, resource, value_json)
        requests.append(build_request(mapping, resource.path, operation, base_url, variables))
    return requests
