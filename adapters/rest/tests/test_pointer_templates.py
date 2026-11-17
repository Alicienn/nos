"""Locked tests of JSON pointers (RFC 6901) and safe templates of the REST adapter (WP1122T).

Everything is local, with no network or wall clock. Every value is invented.

Contract points left open by WP1112 / WP1122, and the choice these tests fix (WP1122 must follow them):

* Faults. Every refusal is a `nos_adapter.errors.ValidationFailed`; a message names the offending pointer or
  variable (never a secret value). No other exception type may leave `pointer.py` or `templates.py`.
* `pointer.py`: `parse_pointer`, `get_pointer`, `set_pointer` (present in the skeleton) and one function the
  skeleton lacks, `remove_pointer(document, pointer) -> copy`. `set_pointer` and `remove_pointer` never change
  their argument. `set_pointer` replaces an existing member or array element, adds a missing member to an
  existing object, appends at `-`; it does NOT create missing parents (`ValidationFailed`). An array index is
  `0` or digits without a leading zero; an index past the end is refused; `-` is write-only.
* `templates.py`: `{name}` is a variable when `name` matches `[A-Za-z_][A-Za-z0-9_-]*`; any other brace text is
  literal or refused, never evaluated. A substituted value is never expanded a second time. In a URL a value
  is percent-encoded with no safe character (`/` becomes `%2F`) and `{base_url}` is inserted as it is; in a body
  a value is replaced by its JSON encoding (a string comes with its quotes, escaped).
* Limits are keyword arguments of `render_url` and `render_body`: `max_output_bytes` (default at most 8 MiB)
  and `max_expansions` (default at most 1000). Beyond a limit: `ValidationFailed`.
* Masking: `render_url_masked(template, base_url, variables, secrets)` and
  `render_body_masked(template, variables, secrets)` return `str` where each variable named in `secrets`
  is replaced by `***`; in a body the mask stands for the whole JSON value, without quotes (display only,
  not valid JSON). `render_url` and `render_body` always send the real value.
* A body value nested more than 100 levels is a `ValidationFailed` too (never `RecursionError`).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
REST_DIR = HERE.parent
SDK_DIR = REST_DIR.parent / "sdk-python"
for _path in (SDK_DIR, REST_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from nos_adapter.errors import ValidationFailed  # noqa: E402
from nos_rest import pointer, templates  # noqa: E402

BASE = "https://svc.example.test/api"
# Invented document of RFC 6901 section 5.
RFC_DOCUMENT: dict[str, Any] = {
    "foo": ["bar", "baz"],
    "": 0,
    "a/b": 1,
    "c%d": 2,
    "e^f": 3,
    "g|h": 4,
    "i\\j": 5,
    'k"l': 6,
    " ": 7,
    "m~n": 8,
}


def _fault_message(call: Any) -> str:
    """Run `call`, require a `ValidationFailed`, return its message."""
    with pytest.raises(ValidationFailed) as info:
        call()
    return str(info.value)


# ---------------------------------------------------------------- JSON pointer


# exigence: BRIEF-TEST-3
def test_json_pointer_escapes_tilde_and_slash():
    assert pointer.parse_pointer("") == []
    assert pointer.parse_pointer("/") == [""]
    assert pointer.parse_pointer("/a~1b/c~0d") == ["a/b", "c~d"]
    # "~01" is "~1", not "/": the slash escape is undone first, the tilde escape last.
    assert pointer.parse_pointer("/~01") == ["~1"]
    # Every example of RFC 6901 section 5.
    expected = {
        "": RFC_DOCUMENT,
        "/foo": ["bar", "baz"],
        "/foo/0": "bar",
        "/": 0,
        "/a~1b": 1,
        "/c%d": 2,
        "/e^f": 3,
        "/g|h": 4,
        "/i\\j": 5,
        '/k"l': 6,
        "/ ": 7,
        "/m~0n": 8,
    }
    for text, value in expected.items():
        assert pointer.get_pointer(RFC_DOCUMENT, text) == value, text
    # A pointer that does not start with "/" and a bad escape are refused.
    for bad in ("a/b", "foo", "/a~", "/a~2b", "/~"):
        _fault_message(lambda bad=bad: pointer.parse_pointer(bad))


# exigence: BRIEF-TEST-3
def test_json_pointer_get_set_and_remove_on_nested_json():
    document = {"a": {"b": {"c": 1}}, "keep": [1, 2]}
    snapshot = json.loads(json.dumps(document))
    assert pointer.get_pointer(document, "/a/b/c") == 1
    assert pointer.get_pointer(document, "/a/b") == {"c": 1}

    replaced = pointer.set_pointer(document, "/a/b/c", 2)
    added = pointer.set_pointer(document, "/a/b/d", {"e": True})
    assert replaced["a"]["b"] == {"c": 2}
    assert added["a"]["b"] == {"c": 1, "d": {"e": True}}
    assert pointer.set_pointer(document, "", {"whole": 1}) == {"whole": 1}
    # The argument is never changed, and the copy shares no mutable part with it.
    assert document == snapshot
    replaced["keep"].append(3)
    assert document == snapshot

    remove = pointer.remove_pointer
    without = remove(document, "/a/b/c")
    assert without["a"]["b"] == {}
    assert remove(document, "/a")["keep"] == [1, 2] and "a" not in remove(document, "/a")
    assert document == snapshot
    # A missing parent is not created.
    message = _fault_message(lambda: pointer.set_pointer(document, "/x/y", 1))
    assert "/x/y" in message


# exigence: BRIEF-TEST-3
def test_json_pointer_array_index_and_dash_append():
    document = {"items": ["a", "b"]}
    assert pointer.get_pointer(document, "/items/0") == "a"
    assert pointer.get_pointer(document, "/items/1") == "b"
    assert pointer.set_pointer(document, "/items/1", "B")["items"] == ["a", "B"]
    assert pointer.set_pointer(document, "/items/-", "c")["items"] == ["a", "b", "c"]
    appended_twice = pointer.set_pointer(pointer.set_pointer(document, "/items/-", "c"), "/items/-", "d")
    assert appended_twice["items"] == ["a", "b", "c", "d"]
    assert pointer.remove_pointer(document, "/items/0")["items"] == ["b"]
    assert document == {"items": ["a", "b"]}
    # Past the end, leading zero, sign, text and a read of "-" are all refused.
    for bad in ("/items/2", "/items/01", "/items/-1", "/items/x", "/items/1.0", "/items/-"):
        _fault_message(lambda bad=bad: pointer.get_pointer(document, bad))
    for bad in ("/items/3", "/items/01", "/items/-1", "/items/x"):
        _fault_message(lambda bad=bad: pointer.set_pointer(document, bad, "z"))
    _fault_message(lambda: pointer.remove_pointer(document, "/items/5"))
    # "-" on an object is the member named "-", not an append.
    assert pointer.set_pointer({"o": {}}, "/o/-", 1) == {"o": {"-": 1}}


# exigence: BRIEF-TEST-3
def test_json_pointer_to_a_missing_path_gives_a_typed_error():
    document = {"a": {"b": 1}, "list": [1], "text": "hello"}
    message = _fault_message(lambda: pointer.get_pointer(document, "/a/zz"))
    assert "/a/zz" in message
    assert "/nothing/here" in _fault_message(lambda: pointer.get_pointer(document, "/nothing/here"))
    # Going through a scalar is a missing path too, not a Python error.
    for through_scalar in ("/a/b/c", "/text/0", "/list/0/x"):
        assert through_scalar in _fault_message(lambda p=through_scalar: pointer.get_pointer(document, p))
    assert "/a/zz" in _fault_message(lambda: pointer.remove_pointer(document, "/a/zz"))
    _fault_message(lambda: pointer.set_pointer(document, "/text/0", "H"))
    # The message does not repeat the document value.
    secret = {"token": "tok-9d41-invented"}
    assert "tok-9d41-invented" not in _fault_message(lambda: pointer.get_pointer(secret, "/token/zz"))


# ---------------------------------------------------------------- templates


# exigence: NSO-DEVICE-ARBRE-11
def test_template_substitutes_variables():
    url = templates.render_url("{base_url}/sites/{site}/racks/{slot}", BASE, {"site": "s1", "slot": 7})
    assert url == f"{BASE}/sites/s1/racks/7"
    # A variable used twice is substituted twice; the template without variable is returned as it is.
    assert templates.render_url("{base_url}/{id}/{id}", BASE, {"id": "x"}) == f"{BASE}/x/x"
    assert templates.render_url("{base_url}/status", BASE, {}) == f"{BASE}/status"
    body = templates.render_body(
        '{"a": {a}, "b": {b}, "c": {c}, "d": {d}, "e": {e}, "f": {f}}',
        {"a": "text", "b": 12, "c": True, "d": None, "e": 1.5, "f": ["x", {"y": 2}]},
    )
    assert isinstance(body, bytes)
    assert json.loads(body) == {"a": "text", "b": 12, "c": True, "d": None, "e": 1.5, "f": ["x", {"y": 2}]}
    assert templates.render_body("", {"unused": 1}) == b""
    # Extra variables that the template does not use are ignored.
    assert templates.render_body('{"a": {a}}', {"a": 1, "b": 2}) == templates.render_body('{"a": {a}}', {"a": 1})
    # The list keys of an instance identifier are template variables.
    assert templates.key_variables("/nos-rest-example:inventory/item[id='a b']") == {"id": "a b"}
    assert templates.key_variables('/m:site[site="s1"]/rack[slot=\'r1\']') == {"site": "s1", "slot": "r1"}
    assert templates.key_variables("/m:table/row[n=7][m='x]y']") == {"n": "7", "m": "x]y"}
    assert templates.key_variables("/m:plain/container") == {}


# exigence: BRIEF-SEC-1
def test_template_cannot_execute_code_or_read_attributes(monkeypatch):
    monkeypatch.setenv("NOS_TEST_ENV_PROBE", "env-probe-value")
    variables = {"id": "abc", "name": "def"}
    hostile = [
        "{id.__class__}",
        "{id.__class__.__mro__}",
        "{id!r}",
        "{id:>40}",
        "{id[0]}",
        "{0}",
        "{}",
        "{__import__('os').getcwd()}",
        "{id + name}",
        "{'a' * 3}",
        "${NOS_TEST_ENV_PROBE}",
        "$NOS_TEST_ENV_PROBE",
        "%(id)s",
        "%NOS_TEST_ENV_PROBE%",
        "{{id}}",
    ]
    for text in hostile:
        for render in (
            lambda t=text: templates.render_url("{base_url}/" + t, BASE, variables).encode(),
            lambda t=text: templates.render_body('{"v": "' + t + '"}', variables),
        ):
            try:
                out = render().decode("utf-8", "replace")
            except ValidationFailed:
                continue  # refusing is allowed; evaluating is not
            for sign in ("<class", "env-probe-value", "abcabc", "defabc", "aaa", "<module"):
                assert sign not in out, (text, out)
    # A value that looks like a template is data: it is not expanded a second time.
    url = templates.render_url("{base_url}/x/{id}", BASE, {"id": "{name}", "name": "SECOND"})
    assert url == f"{BASE}/x/%7Bname%7D"
    body = templates.render_body('{"v": {id}}', {"id": "{name}", "name": "SECOND"})
    assert json.loads(body) == {"v": "{name}"}
    # A substituted value cannot be an attribute path either.
    assert json.loads(templates.render_body('{"v": {id}}', {"id": "{id.__class__}"})) == {"v": "{id.__class__}"}


# exigence: BRIEF-SEC-1
def test_template_percent_encodes_url_segments_and_json_escapes_body_values():
    url = templates.render_url("{base_url}/items/{id}", BASE, {"id": "a b/../c?x=1#f&g%"})
    assert url == f"{BASE}/items/a%20b%2F..%2Fc%3Fx%3D1%23f%26g%25"
    unicode_url = templates.render_url("{base_url}/items/{id}", BASE, {"id": "café"})
    assert unicode_url == f"{BASE}/items/caf%C3%A9"
    # Control characters and a newline cannot split the request line or add a header.
    crlf = templates.render_url("{base_url}/items/{id}", BASE, {"id": "a\r\nX-Evil: 1"})
    assert "\r" not in crlf and "\n" not in crlf and " " not in crlf
    # Only the base URL is inserted as it is.
    assert templates.render_url("{base_url}/x", "https://svc.example.test:8443/a/b", {}) == (
        "https://svc.example.test:8443/a/b/x"
    )

    tricky = 'q"uote \\ back\nline\té {x} ", "admin": true, "z": "'
    body = templates.render_body('{"name": {name}, "n": {n}}', {"name": tricky, "n": 3})
    decoded = json.loads(body)
    assert decoded == {"name": tricky, "n": 3}  # the value stays one string; no key was injected
    assert list(decoded) == ["name", "n"]
    assert b"\n" not in body  # a raw newline would be a control character in a JSON string


# exigence: NSO-DEVICE-ARBRE-11
def test_template_unknown_variable_is_an_error_naming_it():
    message = _fault_message(lambda: templates.render_url("{base_url}/items/{missing_var}", BASE, {"id": "a"}))
    assert "missing_var" in message
    message = _fault_message(lambda: templates.render_body('{"a": {absent-leaf}}', {"a": 1}))
    assert "absent-leaf" in message
    # `base_url` is a variable of URLs only; a body template cannot use it.
    assert "base_url" in _fault_message(lambda: templates.render_body('{"u": {base_url}}', {}))
    # The error never carries the value of a variable that exists.
    leaked = _fault_message(lambda: templates.render_url("{base_url}/{nope}", BASE, {"id": "private-value-7731"}))
    assert "private-value-7731" not in leaked and "nope" in leaked


# exigence: BRIEF-SEC-1
def test_template_size_and_expansion_limits():
    big = "x" * (9 * 1024 * 1024)
    _fault_message(lambda: templates.render_url("{base_url}/{id}", BASE, {"id": big}))  # default limit
    _fault_message(lambda: templates.render_body('{"v": {id}}', {"id": big}))
    _fault_message(lambda: templates.render_url("{base_url}/{id}", BASE, {"id": "y" * 200}, max_output_bytes=100))
    _fault_message(lambda: templates.render_body('{"v": {id}}', {"id": "y" * 200}, max_output_bytes=100))
    # Exactly at the limit is accepted; one byte more is not.
    exact = templates.render_body('{"v": {id}}', {"id": "z" * 10})
    assert templates.render_body('{"v": {id}}', {"id": "z" * 10}, max_output_bytes=len(exact)) == exact
    _fault_message(lambda: templates.render_body('{"v": {id}}', {"id": "z" * 10}, max_output_bytes=len(exact) - 1))
    # Number of expansions: each occurrence counts.
    template = "{base_url}/{a}/{a}/{a}/{a}/{a}"
    assert templates.render_url(template, BASE, {"a": "1"}, max_expansions=10).endswith("/1/1/1/1/1")
    _fault_message(lambda: templates.render_url(template, BASE, {"a": "1"}, max_expansions=3))
    _fault_message(lambda: templates.render_body('[{a},{a},{a},{a}]', {"a": 1}, max_expansions=3))
    _fault_message(lambda: templates.render_body("{a}" * 100_000, {"a": 1}))  # default expansion limit
    # A value nested more than 100 levels is refused (and a very deep one is not a RecursionError).
    nested: Any = "leaf"
    for _ in range(500):
        nested = [nested]
    with pytest.raises(ValidationFailed):
        templates.render_body('{"v": {n}}', {"n": nested})


# exigence: BRIEF-SEC-5
def test_template_secrets_are_substituted_but_masked_in_the_displayed_form():
    secret = "pw-7c1e-invented-secret"
    variables = {"user": "alice", "password": secret}
    template = '{"user": {user}, "password": {password}}'
    real = templates.render_body(template, variables)
    assert json.loads(real) == {"user": "alice", "password": secret}  # what is sent is real
    shown = templates.render_body_masked(template, variables, {"password"})
    assert isinstance(shown, str)
    assert secret not in shown and "***" in shown and "alice" in shown
    assert shown == '{"user": "alice", "password": ***}'  # the mask replaces the whole JSON value, no quotes
    # A secret in a URL is sent as it is and masked in the displayed form.
    url_template = "{base_url}/login/{password}"
    assert templates.render_url(url_template, BASE, variables) == f"{BASE}/login/{secret}"
    shown_url = templates.render_url_masked(url_template, BASE, variables, {"password"})
    assert secret not in shown_url and shown_url == f"{BASE}/login/***"
    # Nothing masked: the displayed form equals the real one.
    assert templates.render_body_masked(template, variables, set()).encode() == real
    # No secret in a refusal either, nor in the text of any exception of the module.
    for call in (
        lambda: templates.render_body('{"p": {password}, "q": {unknown}}', variables),
        lambda: templates.render_body('{"p": {password}}', variables, max_output_bytes=3),
        lambda: templates.render_url("{base_url}/{password}", BASE, variables, max_output_bytes=3),
    ):
        assert secret not in _fault_message(call)
