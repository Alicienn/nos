"""Locked tests of the REST correspondence file (mapping): load, validate, convert, plan requests (WP1122T).

No network or wall clock: every service, name and value below is invented.

Contract points left open by WP1112 / WP1122, and the choice these tests fix (WP1122 must follow them).
They go beyond the skeleton of `mapping.py`, which has no conversion or request function yet.

* Faults. Every refusal is a `nos_adapter.errors.ValidationFailed` whose message names the offending key,
  variable, path or leaf, and never a secret. A raw `KeyError`, `TypeError`, `yaml.YAMLError` or
  `json.JSONDecodeError` must not leave `mapping.py`.
* Two optional keys of a resource, added to the format of WP1112 section 6 (a mapping without them stays
  valid, like `mappings/example.yaml`):
    - `key`: name of the list key leaf (a string, or a list of strings for a composite key);
    - `leaves`: `{leaf-name: {pointer, type, required, values}}`. `pointer` is a JSON pointer relative to one
      list element (resource with `key`) or to the document found at `read_pointer` (container); `type` is
      `string`, `number`, `boolean` or `enum`; `required` is false by default; `values` is a
      `{yang-enum-name: json-value}` table, mandatory for `enum`.
  A leaf name or key name is a variable of the `url` and `body` templates of its resource, with `base_url`
  (URL only). A resource with neither `key` nor `leaves` declares no variable: its templates are not checked
  for variable names (this is what lets `mappings/example.yaml`, which WP1122 does not own, load unchanged).
  The variables of a child list include those of its parents (their keys). In a typed resource, brace
  text that is not a known variable (`{id.__class__}`, `{id!r}`) is refused at load time.
* Paths. The first step of every `path` (resources, state, actions) is `<module>:<name>`; the next steps may
  be bare names. A path of a change is an RFC 7951 instance identifier with key predicates
  (`/m:site[site='s1']/rack[slot='r1']`); the resource is found by removing the predicates.
* Module functions the skeleton lacks, with the signatures fixed here:
    - `validate_base_url(base_url, allow_insecure_http=False) -> str` (the checked URL, no trailing slash);
    - `RestRequest(method, url, body: bytes, headers: dict, success_codes: list[int])` (dataclass);
    - `build_request(mapping, path, operation, base_url, variables) -> RestRequest`;
    - `parse_list_response(mapping, path, body, *, max_bytes=..., max_depth=...) -> list[dict]`;
    - `parse_container_response(mapping, path, body, *, max_bytes=..., max_depth=...) -> dict`;
    - `convert_to_yang(mapping, path, leaf, json_value)` and `convert_to_json(mapping, path, leaf, value)`;
    - `diff_to_requests(mapping, changes, base_url) -> list[RestRequest]` (`changes` are SDK `Change`).
  Defaults of the limits: at most 16 MiB of response and at most 100 levels of nesting.
* Diff to requests. CREATE uses the operation `create`, MERGE `update`, REPLACE `replace`, DELETE and REMOVE
  `delete`; a missing operation is a `ValidationFailed` naming it. The variables of a body are the key
  leaves of the path plus the leaves of the JSON object `value_json`. Order: creations and updates go
  parents first, deletions go children first (the reading chosen for the ambiguous test title: a service
  refuses to remove a parent that still holds children); ties are broken by the path text, so that the
  result does not depend on the order of the input list.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
REST_DIR = HERE.parent
SDK_DIR = REST_DIR.parent / "sdk-python"
EXAMPLE = REST_DIR / "mappings" / "example.yaml"
for _path in (SDK_DIR, REST_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter.errors import ValidationFailed  # noqa: E402
from nos_adapter.types import Change, ChangeOp  # noqa: E402
from nos_rest import mapping as mapping_mod  # noqa: E402

BASE = "https://svc.example.test/api"
ITEM = "/nos-rest-example:inventory/item"
SERVICE = "/nos-rest-example:service"
SITE = "/nos-rest-example:site"
RACK = "/nos-rest-example:site/rack"

ITEM_LEAVES: dict[str, Any] = {
    "id": {"pointer": "/id", "type": "string", "required": True},
    "name": {"pointer": "/label", "type": "string"},
    "quantity": {"pointer": "/qty", "type": "number"},
    "enabled": {"pointer": "/flags/on", "type": "boolean"},
    "mode": {"pointer": "/mode", "type": "enum", "values": {"manual": "MAN", "automatic": "AUTO"}},
}


def _item_resource() -> dict[str, Any]:
    return {
        "path": ITEM,
        "key": "id",
        "leaves": copy.deepcopy(ITEM_LEAVES),
        "list": {"method": "GET", "url": "{base_url}/items", "read_pointer": "/items", "success_codes": [200]},
        "get": {"method": "GET", "url": "{base_url}/items/{id}", "read_pointer": "", "success_codes": [200]},
        "create": {
            "method": "POST",
            "url": "{base_url}/items",
            "body": '{"id": {id}, "label": {name}, "qty": {quantity}}',
            "headers": {"Content-Type": "application/json"},
            "success_codes": [201],
        },
        "replace": {
            "method": "PUT",
            "url": "{base_url}/items/{id}",
            "body": '{"label": {name}, "qty": {quantity}}',
            "success_codes": [200, 204],
        },
        "update": {
            "method": "PATCH",
            "url": "{base_url}/items/{id}",
            "body": '{"label": {name}, "qty": {quantity}}',
            "success_codes": [200, 204],
        },
        "delete": {"method": "DELETE", "url": "{base_url}/items/{id}", "success_codes": [200, 204]},
    }


def _service_resource() -> dict[str, Any]:
    return {
        "path": SERVICE,
        "leaves": {
            "version": {"pointer": "/info/version", "type": "string", "required": True},
            "uptime": {"pointer": "/info/uptime", "type": "number"},
            "healthy": {"pointer": "/healthy", "type": "boolean"},
            "region": {"pointer": "/info/region", "type": "string"},
        },
        "get": {"method": "GET", "url": "{base_url}/service", "read_pointer": "/data", "success_codes": [200]},
    }


def _tree_resources() -> list[dict[str, Any]]:
    """A parent list and a child list, to test the order of requests."""
    return [
        {
            "path": SITE,
            "key": "site",
            "leaves": {"site": {"pointer": "/site", "type": "string"}, "label": {"pointer": "/label", "type": "string"}},
            "create": {
                "method": "POST",
                "url": "{base_url}/sites",
                "body": '{"site": {site}, "label": {label}}',
                "success_codes": [201],
            },
            "delete": {"method": "DELETE", "url": "{base_url}/sites/{site}", "success_codes": [204]},
        },
        {
            "path": RACK,
            "key": "slot",
            "leaves": {"slot": {"pointer": "/slot", "type": "string"}, "size": {"pointer": "/size", "type": "number"}},
            "create": {
                "method": "POST",
                "url": "{base_url}/sites/{site}/racks",
                "body": '{"slot": {slot}, "size": {size}}',
                "success_codes": [201],
            },
            "delete": {"method": "DELETE", "url": "{base_url}/sites/{site}/racks/{slot}", "success_codes": [204]},
        },
    ]


def _raw(resources: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "auth": "bearer",
        "resources": resources if resources is not None else [_item_resource(), _service_resource()],
        "pagination": {"style": "link_header"},
        "fingerprint": {"source": "hash"},
        "state": [],
        "actions": [],
        "notifications": {"style": "poll", "interval_s": 30},
        "rollback": "inverse",
    }


def _mapping(resources: list[dict[str, Any]] | None = None) -> Any:
    return mapping_mod.validate_mapping(_raw(resources))


def _refused(raw: dict[str, Any]) -> str:
    """Validate `raw`, require a `ValidationFailed`, return its message."""
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.validate_mapping(raw)
    return str(info.value)


def _change(path: str, op: ChangeOp, value: dict[str, Any] | None = None) -> Change:
    return Change(path=path, op=op, value_json="" if value is None else json.dumps(value), order=0)


def _shape(requests: list[Any]) -> list[tuple[str, str, bytes]]:
    return [(r.method, r.url, r.body) for r in requests]


# ---------------------------------------------------------------- loading and validation


# exigence: NSO-DEVICE-ARBRE-11
def test_loads_a_valid_mapping_file():
    loaded = mapping_mod.load_mapping(str(EXAMPLE))
    assert loaded.auth == "bearer"
    assert [r.path for r in loaded.resources] == [ITEM]
    operations = loaded.resources[0].operations
    assert sorted(operations) == ["create", "delete", "get", "list", "replace", "update"]
    assert (operations["list"].method, operations["list"].url) == ("GET", "{base_url}/items")
    assert operations["list"].read_pointer == "/items"
    assert operations["create"].method == "POST" and operations["create"].success_codes == [201]
    assert operations["replace"].success_codes == [200, 204]
    assert operations["delete"].method == "DELETE"
    assert loaded.pagination.style == "link_header"
    assert loaded.fingerprint.source == "etag"
    assert [r.path for r in loaded.state] == ["/nos-rest-example:service-state"]
    assert loaded.notifications["style"] == "poll"
    assert loaded.rollback == "inverse"
    # The same content, parsed first, gives the same result.
    assert _mapping().resources[0].operations["update"].method == "PATCH"


# exigence: BRIEF-SEC-1
def test_refuses_unknown_keys_and_names_them(tmp_path):
    for place, mutate in {
        "bogus_top": lambda raw: raw.update(bogus_top=1),
        "bogus_resource": lambda raw: raw["resources"][0].update(bogus_resource=1),
        "bogus_operation": lambda raw: raw["resources"][0]["get"].update(bogus_operation=1),
        "bogus_leaf": lambda raw: raw["resources"][0]["leaves"]["name"].update(bogus_leaf=1),
        "bogus_paging": lambda raw: raw["pagination"].update(bogus_paging=1),
    }.items():
        raw = _raw()
        mutate(raw)
        assert place in _refused(raw)
    # The same through a file; the file is read as plain data (safe loading), never executed.
    text = "auth: none\nresources: []\nbogus_file_key: 1\n"
    path = tmp_path / "unknown.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.load_mapping(str(path))
    assert "bogus_file_key" in str(info.value)
    marker = tmp_path / "executed.txt"
    evil = tmp_path / "evil.yaml"
    evil.write_text(
        f"auth: !!python/object/apply:builtins.exec ['open({str(marker)!r}, \"w\").write(\"x\")']\nresources: []\n",
        encoding="utf-8",
    )
    with pytest.raises(ValidationFailed):
        mapping_mod.load_mapping(str(evil))
    assert not marker.exists()
    with pytest.raises(ValidationFailed):
        mapping_mod.load_mapping(str(tmp_path / "absent.yaml"))
    (tmp_path / "broken.yaml").write_text("auth: [unclosed\n", encoding="utf-8")
    with pytest.raises(ValidationFailed):
        mapping_mod.load_mapping(str(tmp_path / "broken.yaml"))
    # Wrong values of the enumerated keys are refused and named.
    for key, value in (("auth", "kerberos"), ("rollback", "magic")):
        raw = _raw()
        raw[key] = value
        assert value in _refused(raw)
    raw = _raw()
    raw["pagination"] = {"style": "infinite-scroll"}
    assert "infinite-scroll" in _refused(raw)
    for valid in ("none", "basic", "bearer", "oauth2_client_credentials"):
        raw = _raw()
        raw["auth"] = valid
        assert mapping_mod.validate_mapping(raw).auth == valid


# exigence: BRIEF-SEC-1
def test_refuses_url_templates_with_unknown_variables():
    raw = _raw()
    raw["resources"][0]["get"]["url"] = "{base_url}/items/{nope}"
    assert "nope" in _refused(raw)
    raw = _raw()
    raw["resources"][0]["create"]["body"] = '{"id": {id}, "x": {zzz}}'
    assert "zzz" in _refused(raw)
    # Code-like text is not a variable and is refused, not evaluated.
    for hostile in ("{base_url}/{id.__class__}", "{base_url}/{__import__('os')}", "{base_url}/{id!r}"):
        raw = _raw()
        raw["resources"][0]["get"]["url"] = hostile
        _refused(raw)
    # Known variables are accepted: base_url, key leaves, leaves; the child sees the key of its parent.
    mapping = _mapping(_tree_resources())
    assert [r.path for r in mapping.resources] == [SITE, RACK]
    resources = _tree_resources()
    resources[0]["delete"]["url"] = "{base_url}/sites/{site}/racks/{slot}"  # a parent cannot see a child key
    assert "slot" in _refused(_raw(resources))


# exigence: BRIEF-SEC-1
def test_refuses_methods_other_than_get_put_patch_post_delete():
    for method in ("TRACE", "CONNECT", "HEAD", "OPTIONS", "FETCH", "", "GET POST", "get;rm"):
        raw = _raw()
        raw["resources"][0]["get"]["method"] = method
        message = _refused(raw)
        assert "method" in message.lower()
    raw = _raw()
    del raw["resources"][0]["get"]["method"]
    assert "method" in _refused(raw).lower()
    for operation, method in (("list", "GET"), ("create", "POST"), ("replace", "PUT"), ("update", "PATCH"),
                              ("delete", "DELETE")):
        raw = _raw()
        raw["resources"][0][operation]["method"] = method
        assert mapping_mod.validate_mapping(raw).resources[0].operations[operation].method == method


# exigence: BRIEF-SEC-1
def test_refuses_insecure_base_url_unless_explicitly_allowed():
    check = mapping_mod.validate_base_url
    assert check("https://svc.example.test/api") == "https://svc.example.test/api"
    assert check("https://svc.example.test/api/") == "https://svc.example.test/api"
    assert check("https://svc.example.test:8443") == "https://svc.example.test:8443"
    for insecure in ("http://svc.example.test/api", "http://127.0.0.1:8080"):
        with pytest.raises(ValidationFailed):
            check(insecure)
        with pytest.raises(ValidationFailed):
            check(insecure, allow_insecure_http=False)
    assert check("http://127.0.0.1:8080", allow_insecure_http=True) == "http://127.0.0.1:8080"
    for bad in ("", "svc.example.test", "ftp://svc.example.test", "file:///etc/passwd", "https://", "javascript:alert(1)",
                "https://svc.example.test/a b", "https://svc.example.test/\r\nX: 1"):
        with pytest.raises(ValidationFailed):
            check(bad, allow_insecure_http=True)
    # Credentials inside the URL are refused and never repeated in the message.
    with pytest.raises(ValidationFailed) as info:
        check("https://user:pw-3f9a-invented@svc.example.test/api")
    assert "pw-3f9a-invented" not in str(info.value)


# exigence: NSO-DEVICE-ARBRE-09
def test_resource_paths_use_module_qualified_names():
    for bad in ("/inventory/item", "inventory/item", "", "/", "/nos-rest-example:", "/:item", "/a:b:c/item",
                "/nos-rest-example:inventory//item", "/nos-rest-example:inventory/item/"):
        resources = [_item_resource()]
        resources[0]["path"] = bad
        message = _refused(_raw(resources))
        assert "path" in message.lower()
    resources = [_item_resource()]
    resources[0]["path"] = "/inventory/item"
    assert "/inventory/item" in _refused(_raw(resources))
    # State and action paths follow the same rule.
    raw = _raw()
    raw["state"] = [{"path": "/service-state", "get": {"method": "GET", "url": "{base_url}/status"}}]
    assert "/service-state" in _refused(raw)
    raw = _raw()
    raw["actions"] = [{"path": "/reboot", "method": "POST", "url": "{base_url}/reboot"}]
    assert "/reboot" in _refused(raw)
    # Qualified paths are accepted, with bare names after the first step.
    raw = _raw()
    raw["state"] = [{"path": "/nos-rest-example:service-state", "get": {"method": "GET", "url": "{base_url}/status"}}]
    raw["actions"] = [{"path": "/nos-rest-example:reboot", "method": "POST", "url": "{base_url}/reboot"}]
    mapping = mapping_mod.validate_mapping(raw)
    assert mapping.state[0].path == "/nos-rest-example:service-state"
    assert mapping.actions[0].path == "/nos-rest-example:reboot"
    assert [r.path for r in _mapping(_tree_resources()).resources] == [SITE, RACK]
    # Two resources cannot claim the same path.
    twice = [_item_resource(), _item_resource()]
    assert ITEM in _refused(_raw(twice))


# ---------------------------------------------------------------- reading


# exigence: NSO-DEVICE-ARBRE-11
def test_list_resource_builds_a_get_and_parses_an_array_into_list_entries():
    mapping = _mapping()
    request = mapping_mod.build_request(mapping, ITEM, "list", BASE, {})
    assert (request.method, request.url, request.body) == ("GET", f"{BASE}/items", b"")
    assert request.success_codes == [200]
    body = json.dumps(
        {
            "items": [
                {"id": "a", "label": "Alpha", "qty": 3, "flags": {"on": True}, "mode": "MAN"},
                {"id": "b", "label": "Beta", "qty": 4, "extra": "not mapped, dropped", "mode": "AUTO"},
            ],
            "next": None,
        }
    ).encode()
    entries = mapping_mod.parse_list_response(mapping, ITEM, body)
    assert entries == [
        {"id": "a", "name": "Alpha", "quantity": 3, "enabled": True, "mode": "manual"},
        {"id": "b", "name": "Beta", "quantity": 4, "mode": "automatic"},
    ]
    assert mapping_mod.parse_list_response(mapping, ITEM, b'{"items": []}') == []
    for bad in (b'{"items": {"id": "a"}}', b'{"other": []}', b'{"items": ["text"]}',
                b'{"items": [{"label": "no key"}]}', b"not json", b""):
        with pytest.raises(ValidationFailed):
            mapping_mod.parse_list_response(mapping, ITEM, bad)
    # A list that has no declared `list` operation cannot be requested.
    resources = [_item_resource()]
    del resources[0]["list"]
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.build_request(_mapping(resources), ITEM, "list", BASE, {})
    assert "list" in str(info.value)


# exigence: NSO-DEVICE-ARBRE-11
def test_container_resource_maps_json_pointers_to_yang_leaves():
    mapping = _mapping()
    request = mapping_mod.build_request(mapping, SERVICE, "get", BASE, {})
    assert (request.method, request.url) == ("GET", f"{BASE}/service")
    document = {"data": {"info": {"version": "2.4.1", "uptime": 86400, "region": "north"}, "healthy": False}, "x": 1}
    parsed = mapping_mod.parse_container_response(mapping, SERVICE, json.dumps(document).encode())
    assert parsed == {"version": "2.4.1", "uptime": 86400, "region": "north", "healthy": False}
    # Pointers are relative to `read_pointer`: the same keys outside "/data" are not read.
    outside = {"data": {"info": {"version": "1.0"}}, "info": {"uptime": 5}, "healthy": True}
    assert mapping_mod.parse_container_response(mapping, SERVICE, json.dumps(outside).encode()) == {"version": "1.0"}
    # A `read_pointer` that leads nowhere is a typed error naming it.
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.parse_container_response(mapping, SERVICE, b'{"nodata": {}}')
    assert "/data" in str(info.value)
    # Unknown resource path.
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.build_request(mapping, "/nos-rest-example:unknown", "get", BASE, {})
    assert "/nos-rest-example:unknown" in str(info.value)


# ---------------------------------------------------------------- writing


# exigence: BRIEF-SEC-1
def test_key_leaf_is_substituted_into_the_url_template_with_percent_encoding():
    mapping = _mapping()
    request = mapping_mod.build_request(mapping, ITEM, "get", BASE, {"id": "a b/../c?x=1"})
    assert request.url == f"{BASE}/items/a%20b%2F..%2Fc%3Fx%3D1"
    assert request.method == "GET" and request.body == b""
    request = mapping_mod.build_request(mapping, ITEM, "delete", BASE, {"id": "café#1"})
    assert request.url == f"{BASE}/items/caf%C3%A9%231"
    # The key of a change path is taken from its predicate, then encoded.
    changes = [_change(f"{ITEM}[id='x/y z']", ChangeOp.DELETE)]
    assert [r.url for r in mapping_mod.diff_to_requests(mapping, changes, BASE)] == [f"{BASE}/items/x%2Fy%20z"]
    # A missing key variable is an error naming it.
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.build_request(mapping, ITEM, "get", BASE, {})
    assert "id" in str(info.value)


# exigence: NSO-DEVICE-ARBRE-11
def test_create_request_uses_the_body_template_with_values():
    mapping = _mapping()
    values = {"id": "a1", "name": 'He said "hi"\n\\', "quantity": 5}
    request = mapping_mod.build_request(mapping, ITEM, "create", BASE, values)
    assert (request.method, request.url) == ("POST", f"{BASE}/items")
    assert isinstance(request.body, bytes)
    assert json.loads(request.body) == {"id": "a1", "label": 'He said "hi"\n\\', "qty": 5}
    assert request.headers["Content-Type"] == "application/json"
    assert request.success_codes == [201]
    # An injection attempt stays inside its string.
    hostile = {"id": "a", "name": 'x", "admin": true, "y": "', "quantity": 1}
    assert json.loads(mapping_mod.build_request(mapping, ITEM, "create", BASE, hostile).body) == {
        "id": "a",
        "label": 'x", "admin": true, "y": "',
        "qty": 1,
    }
    # The same request is planned from a CREATE change of a diff.
    change = _change(f"{ITEM}[id='a1']", ChangeOp.CREATE, {"id": "a1", "name": "N", "quantity": 5})
    planned = mapping_mod.diff_to_requests(mapping, [change], BASE)
    assert [(r.method, r.url) for r in planned] == [("POST", f"{BASE}/items")]
    assert json.loads(planned[0].body) == {"id": "a1", "label": "N", "qty": 5}
    # A missing body variable is an error naming it.
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.build_request(mapping, ITEM, "create", BASE, {"id": "a1", "name": "N"})
    assert "quantity" in str(info.value)


# exigence: NSO-DEVICE-ARBRE-11
def test_a_list_entry_change_may_carry_the_rfc7951_one_element_array():
    mapping = _mapping()
    entry = {"id": "a1", "name": "N", "quantity": 5}
    wrapped = Change(f"{ITEM}[id=a1]", ChangeOp.CREATE, json.dumps([entry]), 0)
    planned = mapping_mod.diff_to_requests(mapping, [wrapped], BASE)
    assert [(r.method, r.url) for r in planned] == [("POST", f"{BASE}/items")]
    assert json.loads(planned[0].body) == {"id": "a1", "label": "N", "qty": 5}
    two = Change(f"{ITEM}[id=a1]", ChangeOp.CREATE, json.dumps([entry, entry]), 0)
    with pytest.raises(ValidationFailed):
        mapping_mod.diff_to_requests(mapping, [two], BASE)


# exigence: NSO-DEVICE-ARBRE-11
def test_leaf_changes_become_one_replace_of_the_wanted_entry():
    mapping = _mapping()
    desired = {"nos-rest-example:inventory": {"item": [{"id": "a", "name": "N", "quantity": 9}]}}
    leaves = [
        Change(f"{ITEM}[id=a]/quantity", ChangeOp.REPLACE, "9", 0),
        Change(f"{ITEM}[id=a]/name", ChangeOp.REPLACE, json.dumps("N"), 1),
    ]
    lifted = mapping_mod.lift_leaf_changes(mapping, leaves, desired)
    assert [(c.path, c.op) for c in lifted] == [(f"{ITEM}[id=a]", ChangeOp.REPLACE)]
    planned = mapping_mod.diff_to_requests(mapping, lifted, BASE)
    assert [(r.method, r.url) for r in planned] == [("PUT", f"{BASE}/items/a")]
    assert json.loads(planned[0].body) == {"label": "N", "qty": 9}
    # A leaf under an entry that the diff creates is absorbed by the creation.
    created = Change(f"{ITEM}[id=a]", ChangeOp.CREATE, json.dumps([desired["nos-rest-example:inventory"]["item"][0]]), 0)
    assert mapping_mod.lift_leaf_changes(mapping, [created, leaves[0]], desired) == [created]
    # Without the wanted configuration the leaf change is refused, not guessed.
    with pytest.raises(ValidationFailed):
        mapping_mod.lift_leaf_changes(mapping, leaves, None)


# exigence: NSO-DEVICE-ARBRE-11
def test_update_uses_patch_or_put_as_declared():
    value = {"name": "New", "quantity": 9}
    patch = _mapping()
    merged = mapping_mod.diff_to_requests(patch, [_change(f"{ITEM}[id='a']", ChangeOp.MERGE, value)], BASE)
    assert [(r.method, r.url) for r in merged] == [("PATCH", f"{BASE}/items/a")]
    assert json.loads(merged[0].body) == {"label": "New", "qty": 9}
    assert merged[0].success_codes == [200, 204]
    replaced = mapping_mod.diff_to_requests(patch, [_change(f"{ITEM}[id='a']", ChangeOp.REPLACE, value)], BASE)
    assert [(r.method, r.url) for r in replaced] == [("PUT", f"{BASE}/items/a")]
    assert json.loads(replaced[0].body) == {"label": "New", "qty": 9}
    # The service that updates with PUT declares it, and gets PUT.
    resources = [_item_resource()]
    resources[0]["update"]["method"] = "PUT"
    put = _mapping(resources)
    merged = mapping_mod.diff_to_requests(put, [_change(f"{ITEM}[id='a']", ChangeOp.MERGE, value)], BASE)
    assert [(r.method, r.url) for r in merged] == [("PUT", f"{BASE}/items/a")]
    # No operation declared: refusal that names it.
    resources = [_item_resource()]
    del resources[0]["update"]
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.diff_to_requests(_mapping(resources), [_change(f"{ITEM}[id='a']", ChangeOp.MERGE, value)], BASE)
    assert "update" in str(info.value)


# exigence: NSO-DEVICE-ARBRE-11
def test_delete_request_is_built_per_entry():
    mapping = _mapping()
    changes = [
        _change(f"{ITEM}[id='b']", ChangeOp.DELETE),
        _change(f"{ITEM}[id='a']", ChangeOp.REMOVE),
    ]
    requests = mapping_mod.diff_to_requests(mapping, changes, BASE)
    assert len(requests) == 2
    assert {(r.method, r.url, r.body) for r in requests} == {
        ("DELETE", f"{BASE}/items/a", b""),
        ("DELETE", f"{BASE}/items/b", b""),
    }
    assert all(r.success_codes == [200, 204] for r in requests)
    single = mapping_mod.build_request(mapping, ITEM, "delete", BASE, {"id": "z"})
    assert (single.method, single.url, single.body) == ("DELETE", f"{BASE}/items/z", b"")


# ---------------------------------------------------------------- conversions, limits


# exigence: NSO-DEVICE-ARBRE-09
def test_type_conversions_cover_string_number_boolean_and_enum():
    mapping = _mapping()
    to_yang = lambda leaf, value: mapping_mod.convert_to_yang(mapping, ITEM, leaf, value)  # noqa: E731
    to_json = lambda leaf, value: mapping_mod.convert_to_json(mapping, ITEM, leaf, value)  # noqa: E731
    assert to_yang("name", "Alpha") == "Alpha" and to_json("name", "Alpha") == "Alpha"
    assert to_yang("quantity", 12) == 12 and to_yang("quantity", 2.5) == 2.5
    assert isinstance(to_yang("quantity", 12), int) and not isinstance(to_yang("quantity", 12), bool)
    assert to_json("quantity", 12) == 12
    assert to_yang("enabled", True) is True and to_yang("enabled", False) is False
    assert to_json("enabled", True) is True
    assert to_yang("mode", "MAN") == "manual" and to_yang("mode", "AUTO") == "automatic"
    assert to_json("mode", "manual") == "MAN" and to_json("mode", "automatic") == "AUTO"
    for leaf, value in (("name", "x"), ("quantity", 7), ("enabled", False), ("mode", "AUTO")):
        assert to_json(leaf, to_yang(leaf, value)) == value
    # Wrong JSON types and unknown enum values are refused and named; no silent coercion.
    for leaf, value in (("name", 5), ("name", None), ("quantity", "7"), ("quantity", True), ("quantity", None),
                        ("enabled", 1), ("enabled", "true"), ("mode", "UNKNOWN"), ("mode", 1)):
        with pytest.raises(ValidationFailed) as info:
            to_yang(leaf, value)
        assert leaf in str(info.value)
    for leaf, value in (("mode", "nonexistent"), ("quantity", "x"), ("enabled", "yes"), ("name", 1)):
        with pytest.raises(ValidationFailed):
            to_json(leaf, value)
    with pytest.raises(ValidationFailed) as info:
        to_yang("no-such-leaf", 1)
    assert "no-such-leaf" in str(info.value)
    # The body of a request converts the same way: an enum goes out under its JSON value.
    resources = [_item_resource()]
    resources[0]["create"]["body"] = '{"id": {id}, "mode": {mode}, "on": {enabled}}'
    created = mapping_mod.diff_to_requests(
        _mapping(resources),
        [_change(f"{ITEM}[id='a']", ChangeOp.CREATE, {"id": "a", "mode": "automatic", "enabled": True})],
        BASE,
    )
    assert json.loads(created[0].body) == {"id": "a", "mode": "AUTO", "on": True}


# exigence: NSO-DEVICE-ARBRE-09
def test_missing_optional_pointer_is_skipped_and_missing_required_is_an_error():
    mapping = _mapping()
    only_required = json.dumps({"data": {"info": {"version": "3.0"}}}).encode()
    assert mapping_mod.parse_container_response(mapping, SERVICE, only_required) == {"version": "3.0"}
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.parse_container_response(mapping, SERVICE, json.dumps({"data": {"healthy": True}}).encode())
    assert "version" in str(info.value)
    # Explicit null is a value of the wrong type, not an absent leaf.
    with pytest.raises(ValidationFailed):
        mapping_mod.parse_container_response(mapping, SERVICE, json.dumps({"data": {"info": {"version": None}}}).encode())
    # Same rule for each list entry: optional leaves are skipped, the required one is named.
    entries = mapping_mod.parse_list_response(_mapping(), ITEM, b'{"items": [{"id": "only-key"}]}')
    assert entries == [{"id": "only-key"}]
    resources = [_item_resource()]
    resources[0]["leaves"]["name"]["required"] = True
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.parse_list_response(_mapping(resources), ITEM, b'{"items": [{"id": "x"}]}')
    assert "name" in str(info.value)


# exigence: BRIEF-SEC-1
def test_response_size_and_depth_limits_are_enforced():
    mapping = _mapping()
    parse = mapping_mod.parse_container_response
    small = json.dumps({"data": {"info": {"version": "v" * 100}}}).encode()
    assert parse(mapping, SERVICE, small)["version"] == "v" * 100
    with pytest.raises(ValidationFailed):
        parse(mapping, SERVICE, small, max_bytes=len(small) - 1)
    assert parse(mapping, SERVICE, small, max_bytes=len(small))["version"] == "v" * 100
    # Default size limit.
    huge = b'{"data": {"info": {"version": "' + b"x" * (17 * 1024 * 1024) + b'"}}}'
    with pytest.raises(ValidationFailed):
        parse(mapping, SERVICE, huge)
    with pytest.raises(ValidationFailed):
        mapping_mod.parse_list_response(mapping, ITEM, huge)
    # Depth: explicit limit, then the default.
    deep = b'{"data": {"info": {"version": "1", "extra": ' + b"[" * 30 + b"]" * 30 + b"}}}"
    assert parse(mapping, SERVICE, deep)["version"] == "1"
    with pytest.raises(ValidationFailed):
        parse(mapping, SERVICE, deep, max_depth=10)
    deeper = b'{"data": {"info": {"version": "1", "extra": ' + b"[" * 400 + b"]" * 400 + b"}}}"
    with pytest.raises(ValidationFailed):
        parse(mapping, SERVICE, deeper)
    # A body nested far beyond the interpreter limit is still a typed error, not a RecursionError.
    abyss = b"[" * 100_000 + b"]" * 100_000
    with pytest.raises(ValidationFailed):
        parse(mapping, SERVICE, abyss)
    with pytest.raises(ValidationFailed):
        mapping_mod.parse_list_response(mapping, ITEM, abyss, max_depth=50)


# ---------------------------------------------------------------- diff to requests


# exigence: BRIEF-SIG-1
def test_diff_to_requests_orders_parents_first_and_children_last_on_delete():
    mapping = _mapping(_tree_resources())
    rack = f"{SITE}[site='s1']/rack[slot='r1']"
    site = f"{SITE}[site='s1']"
    created = mapping_mod.diff_to_requests(
        mapping,
        [
            _change(rack, ChangeOp.CREATE, {"slot": "r1", "size": 42}),
            _change(site, ChangeOp.CREATE, {"site": "s1", "label": "Main"}),
        ],
        BASE,
    )
    assert [(r.method, r.url) for r in created] == [("POST", f"{BASE}/sites"), ("POST", f"{BASE}/sites/s1/racks")]
    assert json.loads(created[0].body) == {"site": "s1", "label": "Main"}
    assert json.loads(created[1].body) == {"slot": "r1", "size": 42}
    deleted = mapping_mod.diff_to_requests(
        mapping,
        [_change(site, ChangeOp.DELETE), _change(rack, ChangeOp.DELETE)],
        BASE,
    )
    assert [(r.method, r.url) for r in deleted] == [
        ("DELETE", f"{BASE}/sites/s1/racks/r1"),
        ("DELETE", f"{BASE}/sites/s1"),
    ]
    # The child key and the parent key are both read from the one change path.
    other = mapping_mod.diff_to_requests(
        mapping, [_change(f"{SITE}[site='north']/rack[slot='r9']", ChangeOp.DELETE)], BASE
    )
    assert [r.url for r in other] == [f"{BASE}/sites/north/racks/r9"]
    # A change on a path with no resource is a typed error that names it.
    with pytest.raises(ValidationFailed) as info:
        mapping_mod.diff_to_requests(mapping, [_change("/nos-rest-example:nowhere[id='1']", ChangeOp.DELETE)], BASE)
    assert "/nos-rest-example:nowhere" in str(info.value)
    assert mapping_mod.diff_to_requests(mapping, [], BASE) == []


# exigence: BRIEF-SIG-1
def test_diff_to_requests_is_deterministic():
    mapping = _mapping(_tree_resources())
    changes = [
        _change(f"{SITE}[site='s2']", ChangeOp.CREATE, {"site": "s2", "label": "Two"}),
        _change(f"{SITE}[site='s1']/rack[slot='r2']", ChangeOp.CREATE, {"slot": "r2", "size": 20}),
        _change(f"{SITE}[site='s1']", ChangeOp.CREATE, {"site": "s1", "label": "One"}),
        _change(f"{SITE}[site='s1']/rack[slot='r1']", ChangeOp.CREATE, {"slot": "r1", "size": 10}),
    ]
    first = _shape(mapping_mod.diff_to_requests(mapping, changes, BASE))
    assert first == _shape(mapping_mod.diff_to_requests(mapping, list(changes), BASE))
    assert first == _shape(mapping_mod.diff_to_requests(_mapping(_tree_resources()), changes, BASE))
    # The input list is neither changed nor does its order matter for changes of the same rank.
    assert first == _shape(mapping_mod.diff_to_requests(mapping, list(reversed(changes)), BASE))
    assert [c.path for c in changes][0].endswith("[site='s2']")
    urls = [url for _method, url, _body in first]
    assert urls[:2] == [f"{BASE}/sites", f"{BASE}/sites"]  # both parents before any child
    assert urls[2:] == [f"{BASE}/sites/s1/racks", f"{BASE}/sites/s1/racks"]
    bodies = [json.loads(body) for _m, _u, body in first]
    assert [b.get("site") for b in bodies[:2]] == ["s1", "s2"]  # tie broken by path text
    assert [b.get("slot") for b in bodies[2:]] == ["r1", "r2"]
