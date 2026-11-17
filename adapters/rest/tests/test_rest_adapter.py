"""Locked tests of the complete generic REST adapter (WP1123T): HTTP, authentication, paging, transactions.

The tests run the adapter in process against `rest_sim.RestSim`, an invented REST service on loopback
(standard library only), and the launcher as a process for the package tests. Passwords, tokens and
client secrets are drawn at run time; the modeled service is synthetic.

Choices that the contract (WP1112 section 6) and WP1122 leave open, and that WP1123 must follow:

* Settings of `connect` beyond the contract: `allow_insecure_http` (boolean, false by default: `base_url`
  must be https without it; the tests use a local http service with `true`), `ca_file` (path of a PEM file
  that replaces the system trust store). `verify_tls: false` is refused with a `ValidationFailed` that names
  `verify_tls`. `mapping` may be an absolute path. `token_url` is a full URL. Both new keys go into the
  `settings_schema` of `adapter.yaml`.
* Credentials: basic = username + secret `password`; bearer = secret `token`; OAuth 2 = secrets `client_id`
  and `client_secret` (client credentials grant, form body). A token is cached until `expires_in` is over
  and fetched again when it is; a 401 gives one token renewal and one retry, then `AUTH_FAILED`.
* `describe` reports the mapping of the most recently connected device (before any `connect`: only
  `atomic_commit` false and the adapter name are checked): `rollback` is `inverse` -> INVERSE_COMMANDS,
  `snapshot` -> SNAPSHOT_RESTORE, `none` -> NONE; `state_data`, `actions` and `notifications` are true when
  the mapping has state resources, actions and a notification style; the fingerprint kind is
  DEVICE_SIGNATURE for `etag`, `header` and `body_pointer`, HASH_OF_CONFIG for `hash`.
* `get_config` returns `{"<module>:<top container>": {...}}`: the first step of a mapped path is the module
  qualified top container, a list is a JSON array of YANG-side entries, a container is an object. Paths
  without a parent resource (like `/m:inventory/item`) are nested under their parent container.
* `prepare` sends only GET requests (the previous values of the touched resources; a 404 means "absent");
  each step of the plan text holds the HTTP method and the URL path. `commit` sends the requests of
  `mapping.diff_to_requests`, in that order and nothing else; `steps_applied` counts them.
* A failure in the middle of `commit` with `rollback: inverse` undoes the applied requests (a created
  resource is deleted, an updated or deleted one is restored from the previous values) and raises the
  fault with `effect` UNCHANGED; when the undo fails too, the effect is MODIFIED or UNCERTAIN. With
  `snapshot`, `prepare` saves the whole JSON of each touched container and `revert` sends it back, as it
  was read, with the `replace` operation. With `none`, `revert` raises `NotSupported`. A second `revert` of
  the same token raises nothing.
* A Link header whose `next` points to another origin than the first URL is not followed and is a fault.
* Faults: 401 -> AUTH_FAILED; 404 and 422 (any other 4xx) -> REJECTED_BY_DEVICE; 409 -> CONFLICT; 5xx and a
  cut connection and a refused connection -> UNREACHABLE with `retryable` true; a redirect (the adapter
  never follows one) -> REJECTED_BY_DEVICE; a paging loop, more pages than `paging.MAX_PAGES`, a response
  over `mapping.MAX_RESPONSE_BYTES` (16 MiB, checked while reading, and from `Content-Length`), a failed
  action output, an unknown path -> VALIDATION. GET, PUT and DELETE are tried again once or more on 503;
  POST and PATCH never are.
* Notifications: `poll` reads `url` every `interval_s`; the first read is the baseline; each later change
  of the JSON found at `read_pointer` is one notification whose `payload_json` is the new value. `sse`
  reads the event stream at `url`; each event is one notification whose `payload_json` is its data. A
  mapping without a notification section makes `notifications` raise `NotSupported`; an unknown style is a
  `ValidationFailed` at `connect` that names it (WP1122 already refuses it when the mapping loads).
* An action answers with the JSON found at the `read_pointer` of its request; a missing pointer or a
  non-object is a `ValidationFailed`.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import traceback
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
import yaml

from nos_adapter import (
    AdapterFault,
    Change,
    ChangeOp,
    Conflict,
    Credentials,
    FaultCode,
    FaultEffect,
    FingerprintKind,
    NotSupported,
    RollbackStrategy,
    ValidationFailed,
)
from nos_adapter._proto import nos_adapter_v1_pb2 as pb
from nos_adapter.conformance import Scenario
from nos_adapter.conformance import run as run_kit
from nos_rest import mapping as mapping_mod
from nos_rest import paging
from nos_rest.adapter import RestAdapter
from nos_rest.auth import Authenticator
from nos_rest.client import HttpResponse
from nos_rest.mapping import Pagination
from rest_sim import RestSim

REST_DIR = Path(__file__).resolve().parent.parent
ITEM = "/nos-rest-example:inventory/item"
SETTINGS = "/nos-rest-example:settings"
STATE = "/nos-rest-example:service-state"
ACTION = "/nos-rest-example:reboot"
INVENTORY = "nos-rest-example:inventory"
GUARD = 60.0
WRITES = ("POST", "PUT", "PATCH", "DELETE")


# ------------------------------------------------------------------------------------ data and helpers


def items_data() -> list[dict[str, Any]]:
    """Service-native items (`label` and `qty` are the service names of the leaves `name` and `quantity`)."""
    return [{"id": "a", "label": "alpha", "qty": 3}, {"id": "b", "label": "beta", "qty": 5}]


def settings_data() -> dict[str, Any]:
    return {"hostname": "h1", "mtu": 1500, "extra": "keep-me"}


def expected_config(items: list[dict[str, Any]] | None = None, settings: dict[str, Any] | None = None) -> dict[str, Any]:
    items = items_data() if items is None else items
    settings = settings_data() if settings is None else settings
    return {
        INVENTORY: {"item": [{"id": i["id"], "name": i["label"], "quantity": i["qty"]} for i in items]},
        "nos-rest-example:settings": {"hostname": settings["hostname"], "mtu": settings["mtu"]},
    }


def make_sim(factory, items: list[dict[str, Any]] | None = None, **kwargs: Any) -> RestSim:
    resources = {
        "/items": items_data() if items is None else items,
        "/settings": settings_data(),
        "/status": {"version": "1.2.3"},
        "/meta": {"meta": {"revision": "r-1"}},
        "/events": {"events": {"counter": 0}},
    }
    return factory(resources=resources, **kwargs)


def mapping_dict(**over: Any) -> dict[str, Any]:
    """A valid mapping of the invented inventory service; keyword arguments replace top-level keys (None removes)."""
    item_body = '{"label": {name}, "qty": {quantity}}'
    settings_body = '{"hostname": {hostname}, "mtu": {mtu}}'
    mapping: dict[str, Any] = {
        "auth": "bearer",
        "resources": [
            {
                "path": ITEM,
                "key": "id",
                "leaves": {
                    "id": {"pointer": "/id", "type": "string", "required": True},
                    "name": {"pointer": "/label", "type": "string"},
                    "quantity": {"pointer": "/qty", "type": "number"},
                },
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
                    "body": item_body,
                    "headers": {"Content-Type": "application/json"},
                    "success_codes": [200, 204],
                },
                "update": {
                    "method": "PATCH",
                    "url": "{base_url}/items/{id}",
                    "body": item_body,
                    "headers": {"Content-Type": "application/json"},
                    "success_codes": [200, 204],
                },
                "delete": {"method": "DELETE", "url": "{base_url}/items/{id}", "success_codes": [200, 204]},
            },
            {
                "path": SETTINGS,
                "leaves": {
                    "hostname": {"pointer": "/hostname", "type": "string"},
                    "mtu": {"pointer": "/mtu", "type": "number"},
                },
                "get": {"method": "GET", "url": "{base_url}/settings", "read_pointer": "", "success_codes": [200]},
                "replace": {
                    "method": "PUT",
                    "url": "{base_url}/settings",
                    "body": settings_body,
                    "headers": {"Content-Type": "application/json"},
                    "success_codes": [200],
                },
                "update": {
                    "method": "PATCH",
                    "url": "{base_url}/settings",
                    "body": settings_body,
                    "headers": {"Content-Type": "application/json"},
                    "success_codes": [200],
                },
            },
        ],
        "pagination": {"style": "link_header"},
        "fingerprint": {"source": "etag", "url": "{base_url}/items"},
        "state": [
            {
                "path": STATE,
                "leaves": {"version": {"pointer": "/version", "type": "string"}},
                "get": {"method": "GET", "url": "{base_url}/status", "read_pointer": "", "success_codes": [200]},
            }
        ],
        "actions": [
            {
                "path": ACTION,
                "method": "POST",
                "url": "{base_url}/actions/reboot",
                "body": '{"delay": {delay}}',
                "read_pointer": "/result",
                "success_codes": [200],
            }
        ],
        "rollback": "inverse",
    }
    for key, value in over.items():
        if value is None:
            mapping.pop(key, None)
        else:
            mapping[key] = value
    return mapping


def write_mapping(directory: Path, name: str = "mapping.yaml", **over: Any) -> str:
    path = directory / name
    path.write_text(yaml.safe_dump(mapping_dict(**over), sort_keys=False), encoding="utf-8")
    return str(path)


async def open_adapter(
    sim: RestSim,
    mapping_path: str,
    *,
    username: str = "",
    secret: dict[str, str] | None = None,
    device: str = "dev1",
    **settings: Any,
) -> RestAdapter:
    adapter = RestAdapter()
    merged: dict[str, Any] = {
        "mapping": mapping_path,
        "base_url": sim.base_url,
        "allow_insecure_http": True,
        "timeout_s": 10,
    }
    merged.update(settings)
    credentials = Credentials(username, {k: v.encode("utf-8") for k, v in (secret or {}).items()})
    await adapter.connect(device, "127.0.0.1", sim.port, merged, credentials)
    return adapter


class Rig:
    """A bearer-protected simulator, a mapping file and an opener for adapters."""

    def __init__(self, sim_factory, rand, tmp_path: Path, tag: str = "rig", *, pages: dict[str, Any] | None = None,
                 items: list[dict[str, Any]] | None = None, **mapping_over: Any) -> None:
        self.token = rand(16)
        self.sim = make_sim(sim_factory, items=items, auth={"scheme": "bearer", "token": self.token}, pages=pages)
        self.mapping_path = write_mapping(tmp_path, f"{tag}.yaml", **mapping_over)

    async def open(self, **settings: Any) -> RestAdapter:
        return await open_adapter(self.sim, self.mapping_path, secret={"token": self.token}, **settings)


def writes(sim: RestSim) -> list[tuple[str, str]]:
    return [(e["method"], e["path"]) for e in sim.log() if e["method"] in WRITES]


def change(item: str, op: ChangeOp, name: str = "", quantity: int = 0) -> Change:
    value = "" if op in (ChangeOp.DELETE, ChangeOp.REMOVE) else json.dumps({"id": item, "name": name, "quantity": quantity})
    return Change(f"{ITEM}[id='{item}']", op, value, 0)


def mixed_changes() -> list[Change]:
    return [
        change("a", ChangeOp.MERGE, "alpha2", 30),
        change("n1", ChangeOp.CREATE, "new", 9),
        change("b", ChangeOp.DELETE),
    ]


def settings_change(hostname: str, mtu: int) -> Change:
    return Change(SETTINGS, ChangeOp.MERGE, json.dumps({"hostname": hostname, "mtu": mtu}), 0)


async def apply(adapter: RestAdapter, txn: str, changes: list[Change]) -> tuple[Any, Any]:
    plan = await adapter.prepare("dev1", txn, changes, None, False)
    result = await adapter.commit("dev1", txn, plan.token)
    return plan, result


def fault_of(run, coro) -> AdapterFault:
    with pytest.raises(AdapterFault) as info:
        run(coro)
    return info.value


# ------------------------------------------------------------------------------------ authentication


# exigence: NSO-DEVICE-AUTHGROUP-01
def test_basic_auth_header_comes_from_credentials(sim_factory, rand, run, tmp_path):
    user, password = "user-" + rand(4), rand(12)
    auth = Authenticator("basic", Credentials(user, {"password": password.encode()}), {})
    headers = {k.lower(): v for k, v in run(auth.headers()).items()}
    expected = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
    assert headers == {"authorization": expected}
    assert password not in repr(auth) and password not in str(auth)

    sim = make_sim(sim_factory, auth={"scheme": "basic", "username": user, "password": password})
    path = write_mapping(tmp_path, auth="bearer")  # the setting `auth` replaces the file

    async def go():
        adapter = await open_adapter(sim, path, username=user, secret={"password": password}, auth="basic")
        assert await adapter.get_config("dev1", []) == expected_config()
        await adapter.disconnect("dev1")
        wrong = await open_adapter(sim, path, username=user, secret={"password": rand(12)}, auth="basic")
        await wrong.get_config("dev1", [])

    problem = fault_of(run, go())
    assert problem.code == FaultCode.AUTH_FAILED
    assert {e["auth"] for e in sim.log() if e["status"] == 200} == {"basic"}


# exigence: NSO-DEVICE-AUTHGROUP-01
def test_bearer_token_header(sim_factory, rand, run, tmp_path):
    token = rand(20)
    auth = Authenticator("bearer", Credentials("", {"token": token.encode()}), {})
    assert {k.lower(): v for k, v in run(auth.headers()).items()} == {"authorization": f"Bearer {token}"}
    assert token not in repr(auth)
    assert run(Authenticator("none", Credentials(), {}).headers()) == {}

    rig = Rig(sim_factory, rand, tmp_path)

    async def good():
        adapter = await rig.open()
        assert await adapter.get_config("dev1", []) == expected_config()

    run(good())
    assert {e["auth"] for e in rig.sim.log() if e["status"] == 200} == {"bearer"}

    rig.sim.clear_log()

    async def bad():
        adapter = await open_adapter(rig.sim, rig.mapping_path, secret={"token": rand(20)})
        await adapter.get_config("dev1", [])

    assert fault_of(run, bad()).code == FaultCode.AUTH_FAILED
    assert rig.sim.count("GET", "/items") == 1  # a fixed token is not renewed, so there is no second try


def oauth_sim(sim_factory, rand, expires_in: int = 3600) -> tuple[RestSim, str, str]:
    client_id, client_secret = "client-" + rand(4), rand(16)
    sim = make_sim(
        sim_factory,
        auth={"scheme": "oauth2", "client_id": client_id, "client_secret": client_secret, "expires_in": expires_in},
    )
    return sim, client_id, client_secret


async def open_oauth(sim: RestSim, path: str, client_id: str, client_secret: str, device: str = "dev1") -> RestAdapter:
    return await open_adapter(
        sim, path, secret={"client_id": client_id, "client_secret": client_secret},
        token_url=f"{sim.base_url}/oauth/token", device=device,
    )


# exigence: NSO-DEVICE-AUTHGROUP-01
def test_oauth2_client_credentials_fetches_and_caches_the_token(sim_factory, rand, run, tmp_path):
    path = write_mapping(tmp_path, auth="oauth2_client_credentials")
    sim, client_id, client_secret = oauth_sim(sim_factory, rand)

    async def cached():
        adapter = await open_oauth(sim, path, client_id, client_secret)
        for _ in range(2):
            assert await adapter.get_config("dev1", []) == expected_config()

    run(cached())
    assert sim.count("POST", "/oauth/token") == 1
    assert len(sim.issued_tokens()) == 1
    assert {e["auth"] for e in sim.log() if e["path"] in ("/items", "/settings")} == {"bearer"}

    short, short_id, short_secret = oauth_sim(sim_factory, rand, expires_in=0)

    async def expired():
        adapter = await open_oauth(short, path, short_id, short_secret)
        for _ in range(2):
            assert await adapter.get_config("dev1", []) == expected_config()

    run(expired())
    assert short.count("POST", "/oauth/token") >= 2  # a token that is already over is fetched again

    async def wrong():
        adapter = await open_oauth(sim, path, client_id, rand(16))
        await adapter.get_config("dev1", [])

    assert fault_of(run, wrong()).code == FaultCode.AUTH_FAILED


# exigence: NSO-DEVICE-AUTHGROUP-01
def test_oauth2_refreshes_once_on_a_401_then_gives_auth_failed(sim_factory, rand, run, tmp_path):
    path = write_mapping(tmp_path, auth="oauth2_client_credentials")
    sim, client_id, client_secret = oauth_sim(sim_factory, rand)

    async def go():
        adapter = await open_oauth(sim, path, client_id, client_secret)
        assert await adapter.get_config("dev1", []) == expected_config()
        assert sim.count("POST", "/oauth/token") == 1
        sim.revoke_tokens()  # the service forgets the token: 401, one renewal, one retry, success
        assert await adapter.get_config("dev1", []) == expected_config()
        assert sim.count("POST", "/oauth/token") == 2
        sim.clear_log()
        sim.fail_next("GET", "/items", 401, count=2)  # even a new token is refused
        with pytest.raises(AdapterFault) as info:
            await adapter.get_config("dev1", [])
        return info.value

    problem = run(go())
    assert problem.code == FaultCode.AUTH_FAILED
    assert problem.effect == FaultEffect.UNCHANGED
    assert sim.count("GET", "/items") == 2  # the request and its single retry
    assert sim.count("POST", "/oauth/token") == 1  # one renewal, no loop


# exigence: BRIEF-SEC-5
def test_secrets_and_tokens_never_appear_in_logs_faults_or_repr(sim_factory, rand, run, tmp_path, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    seen: list[str] = []
    secrets_list: list[str] = []

    def note(*values: Any) -> None:
        seen.extend(v if isinstance(v, str) else repr(v) for v in values)

    async def exercise(adapter: RestAdapter, sim: RestSim) -> None:
        note(adapter, repr(adapter), str(adapter))
        note(json.dumps(await adapter.get_config("dev1", [])))
        note(json.dumps(await adapter.get_state("dev1", [])))
        note(await adapter.fingerprint("dev1"))
        plan, result = await apply(adapter, "t-secret", [change("a", ChangeOp.MERGE, "alpha2", 30)])
        note(plan, repr(plan), [s.text for s in plan.steps], plan.warnings, result)
        await adapter.revert("dev1", "t-secret", result.revert_token)
        for status in (401, 500, 404):
            sim.fail_next("GET", "/items", status, count=5)
            with pytest.raises(AdapterFault) as info:
                await adapter.get_config("dev1", [])
            note(str(info.value), repr(info.value), info.value.message,
                 "".join(traceback.format_exception(info.value)))
            sim.clear_faults()
        sim.drop_next("GET", "/items", count=5)
        with pytest.raises(AdapterFault) as cut:
            await adapter.get_config("dev1", [])
        note(str(cut.value), repr(cut.value), "".join(traceback.format_exception(cut.value)))
        sim.clear_faults()
        note(json.dumps(sim.log()))
        await adapter.disconnect("dev1")

    async def full(opener, sim: RestSim) -> None:  # one event loop for the whole life of an adapter
        await exercise(await opener(), sim)

    # basic
    user, password = "user-" + rand(4), rand(12)
    basic = make_sim(sim_factory, auth={"scheme": "basic", "username": user, "password": password})
    basic_path = write_mapping(tmp_path, "basic.yaml", auth="basic")
    secrets_list += [password, base64.b64encode(f"{user}:{password}".encode()).decode()]
    run(full(lambda: open_adapter(basic, basic_path, username=user, secret={"password": password}), basic))
    # bearer
    rig = Rig(sim_factory, rand, tmp_path, "bearer")
    secrets_list.append(rig.token)
    run(full(rig.open, rig.sim))
    # OAuth 2
    oauth_path = write_mapping(tmp_path, "oauth.yaml", auth="oauth2_client_credentials")
    sim, client_id, client_secret = oauth_sim(sim_factory, rand)
    secrets_list += [client_secret]
    run(full(lambda: open_oauth(sim, oauth_path, client_id, client_secret), sim))
    secrets_list += sim.issued_tokens()
    assert sim.issued_tokens()

    captured = capsys.readouterr()
    everything = "\n".join(seen) + caplog.text + captured.out + captured.err
    for secret in secrets_list:
        assert secret not in everything


# ------------------------------------------------------------------------------------ transport safety


# exigence: BRIEF-SEC-1
def test_tls_verification_is_on_by_default_and_ca_file_is_supported(sim_factory, tls_files, rand, run, tmp_path):
    token = rand(16)
    sim = make_sim(sim_factory, auth={"scheme": "bearer", "token": token}, tls=tls_files)
    plain = make_sim(sim_factory, auth={"scheme": "bearer", "token": token})
    path = write_mapping(tmp_path)

    async def attempt(base_url: str, **extra: Any) -> Any:
        adapter = RestAdapter()
        settings = {"mapping": path, "base_url": base_url, "timeout_s": 10, **extra}
        await adapter.connect("dev1", "127.0.0.1", sim.port, settings, Credentials("", {"token": token.encode()}))
        try:
            return await adapter.get_config("dev1", [])
        finally:
            await adapter.disconnect("dev1")

    unverified = fault_of(run, attempt(sim.base_url))  # a self-signed certificate is not trusted by default
    assert unverified.code == FaultCode.UNREACHABLE
    assert sim.log() == []

    assert run(attempt(sim.base_url, ca_file=tls_files[0])) == expected_config()
    assert {e["auth"] for e in sim.log()} == {"bearer"}

    refused = fault_of(run, attempt(sim.base_url, ca_file=tls_files[0], verify_tls=False))
    assert refused.code == FaultCode.VALIDATION
    assert "verify_tls" in refused.message

    insecure = fault_of(run, attempt(plain.base_url))  # http is refused unless the test switch is on
    assert insecure.code == FaultCode.VALIDATION
    assert plain.log() == []

    missing = fault_of(run, attempt(sim.base_url, ca_file=str(tmp_path / "no-such-file.pem")))
    assert missing.code == FaultCode.VALIDATION


# ------------------------------------------------------------------------------------ paging


def fake_link_fetch(pages: int, calls: list[str], header: str = "Link"):
    async def fetch(url: str) -> HttpResponse:
        calls.append(url)
        number = int(parse_qs(urlsplit(url).query).get("page", ["1"])[0])
        headers = {header: f'<https://svc.example.test/items?page={number + 1}>; rel="next"'} if number < pages else {}
        return HttpResponse(200, headers, json.dumps({"items": [{"id": f"p{number}"}]}).encode())

    return fetch


# exigence: NSO-DEVICE-ARBRE-11
def test_link_header_pagination_is_followed_up_to_the_page_limit(sim_factory, rand, run, tmp_path):
    items = [{"id": f"i{n:02d}", "label": f"l{n}", "qty": n} for n in range(7)]
    rig = Rig(sim_factory, rand, tmp_path, pages={"style": "link_header", "size": 2}, items=items)

    async def go():
        adapter = await rig.open()
        return await adapter.get_config("dev1", [])

    config = run(go())
    assert [e["id"] for e in config[INVENTORY]["item"]] == [i["id"] for i in items]
    pages = [e["query"].get("page") for e in rig.sim.log() if e["path"] == "/items"]
    assert pages == [None, "2", "3", "4"]

    # a service that points to another origin is not followed (the credentials would go along)
    other = make_sim(sim_factory)
    rig.sim.set_handler("GET", "/items", lambda request: (
        200, {"items": []}, {"Link": f'<{other.base_url}/items?page=2>; rel="next"'}))
    problem = fault_of(run, go())
    assert isinstance(problem, AdapterFault)
    assert other.log() == []

    # the limit itself: exactly MAX_PAGES pages are fine, the next one is refused
    for header in ("Link", "link"):
        calls: list[str] = []
        found = run(paging.fetch_all("https://svc.example.test/items", Pagination(style="link_header"),
                                     fake_link_fetch(paging.MAX_PAGES, calls, header), "/items"))
        assert [i["id"] for i in found] == [f"p{n}" for n in range(1, paging.MAX_PAGES + 1)]
        assert len(calls) == paging.MAX_PAGES


# exigence: NSO-DEVICE-ARBRE-11
def test_cursor_and_offset_pagination(sim_factory, rand, run, tmp_path):
    items = [{"id": f"i{n}", "label": f"l{n}", "qty": n} for n in range(5)]
    wanted = [i["id"] for i in items]

    cursor = Rig(
        sim_factory, rand, tmp_path, "cursor", pages={"style": "cursor", "size": 2}, items=items,
        pagination={"style": "cursor", "next_pointer": "/next", "cursor_param": "cursor",
                    "limit_param": "limit", "page_size": 2},
    )

    async def read(rig: Rig) -> dict[str, Any]:
        adapter = await rig.open()
        return await adapter.get_config("dev1", [])

    assert [e["id"] for e in run(read(cursor))[INVENTORY]["item"]] == wanted
    queries = [e["query"] for e in cursor.sim.log() if e["path"] == "/items"]
    assert [q.get("cursor") for q in queries] == [None, "cur-2", "cur-4"]
    assert {q.get("limit") for q in queries} == {"2"}

    offset = Rig(
        sim_factory, rand, tmp_path, "offset", pages={"style": "offset", "size": 2}, items=items,
        pagination={"style": "offset", "offset_param": "offset", "limit_param": "limit",
                    "page_size": 2, "total_pointer": "/total"},
    )
    assert [e["id"] for e in run(read(offset))[INVENTORY]["item"]] == wanted
    queries = [e["query"] for e in offset.sim.log() if e["path"] == "/items"]
    assert [int(q.get("offset", 0)) for q in queries] == [0, 2, 4]  # the total tells the end: no fourth request
    assert {q.get("limit") for q in queries} == {"2"}


# exigence: BRIEF-SEC-1
def test_pagination_loop_is_detected_and_max_pages_is_enforced(run):
    async def go(pagination: Pagination, fetch) -> None:
        with pytest.raises(AdapterFault) as info:
            await paging.fetch_all("https://svc.example.test/items", pagination, fetch, "/items")
        assert info.value.code == FaultCode.VALIDATION

    # Link header: page 1 points to page 2, page 2 points back to page 1
    calls: list[str] = []

    async def link_loop(url: str) -> HttpResponse:
        calls.append(url)
        number = int(parse_qs(urlsplit(url).query).get("page", ["1"])[0])
        target = 2 if number == 1 else 1
        return HttpResponse(200, {"Link": f'<https://svc.example.test/items?page={target}>; rel="next"'},
                            json.dumps({"items": [{"id": f"p{number}"}]}).encode())

    run(go(Pagination(style="link_header"), link_loop))
    assert 2 <= len(calls) <= 4

    # cursor: the service keeps answering with the same cursor
    calls = []

    async def cursor_loop(url: str) -> HttpResponse:
        calls.append(url)
        return HttpResponse(200, {}, json.dumps({"items": [{"id": "x"}], "next": "same"}).encode())

    cursor = Pagination(style="cursor", options={"next_pointer": "/next", "cursor_param": "cursor",
                                                 "limit_param": "limit", "page_size": 1})
    run(go(cursor, cursor_loop))
    assert 2 <= len(calls) <= 4

    # more pages than the hard limit, every URL different
    calls = []
    run(go(Pagination(style="link_header"), fake_link_fetch(paging.MAX_PAGES + 50, calls)))
    assert len(calls) <= paging.MAX_PAGES

    # offset without total: a service that never runs out of items stops at the hard limit too
    calls = []

    async def offset_endless(url: str) -> HttpResponse:
        calls.append(url)
        return HttpResponse(200, {}, json.dumps({"items": [{"id": "x"}]}).encode())

    offset = Pagination(style="offset", options={"offset_param": "offset", "limit_param": "limit", "page_size": 1})
    run(go(offset, offset_endless))
    assert len(calls) <= paging.MAX_PAGES


# exigence: NSO-DEVICE-ARBRE-11
def test_get_config_assembles_every_page_into_one_json(sim_factory, rand, run, tmp_path):
    items = [{"id": f"i{n}", "label": f"l{n}", "qty": n} for n in range(5)]
    rig = Rig(sim_factory, rand, tmp_path, pages={"style": "link_header", "size": 2}, items=items)

    async def go():
        adapter = await rig.open()
        whole = await adapter.get_config("dev1", [])
        rig.sim.clear_log()
        only = await adapter.get_config("dev1", [ITEM])
        return whole, only

    whole, only = run(go())
    assert whole == expected_config(items)
    assert json.loads(json.dumps(whole)) == whole
    assert all(re.fullmatch(r"[A-Za-z_][\w.-]*:[A-Za-z_][\w.-]*", key) for key in whole)
    assert only == {INVENTORY: whole[INVENTORY]}  # a filter restricts the answer ...
    assert {e["path"] for e in rig.sim.log()} == {"/items"}  # ... and the requests


# ------------------------------------------------------------------------------------ transactions


# exigence: NSO-TXN-ATOMIQUE-01
def test_describe_declares_the_rollback_from_the_mapping(sim_factory, rand, run, tmp_path):
    expected = {
        "inverse": RollbackStrategy.INVERSE_COMMANDS,
        "snapshot": RollbackStrategy.SNAPSHOT_RESTORE,
        "none": RollbackStrategy.NONE,
    }

    async def go():
        before = await RestAdapter().describe()
        assert before.atomic_commit is False
        assert before.adapter_name == "rest"
        assert before.protocol_version == 1
        for name, strategy in expected.items():
            rig = Rig(sim_factory, rand, tmp_path, name, rollback=name)
            caps = await (await rig.open()).describe()
            assert caps.atomic_commit is False
            assert caps.rollback == strategy, name
            assert caps.state_data and caps.actions and not caps.notifications
            assert caps.fingerprint == FingerprintKind.DEVICE_SIGNATURE
        rig = Rig(sim_factory, rand, tmp_path, "full", notifications={"style": "poll", "interval_s": 5,
                                                                      "url": "{base_url}/events", "read_pointer": "/events"})
        assert (await (await rig.open()).describe()).notifications
        bare = Rig(sim_factory, rand, tmp_path, "bare", state=None, actions=None, fingerprint={"source": "hash"})
        caps = await (await bare.open()).describe()
        assert not caps.state_data and not caps.actions and not caps.notifications
        assert caps.fingerprint == FingerprintKind.HASH_OF_CONFIG

    run(go())


# exigence: NSO-TXN-ROLLBACK-01
def test_prepare_reads_previous_values_for_inverse_rollback(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)

    async def go():
        adapter = await rig.open()
        rig.sim.clear_log()
        plan = await adapter.prepare("dev1", "t1", mixed_changes(), None, False)
        assert plan.token and not plan.nothing_to_do and len(plan.steps) == 3
        reads = {e["path"] for e in rig.sim.log() if e["method"] == "GET"}
        assert {"/items/a", "/items/b"} <= reads  # the previous values of the resources that change
        assert writes(rig.sim) == []
        assert rig.sim.get_resource("/items") == items_data()
        await adapter.abort("dev1", "t1", plan.token)

        dry = await adapter.prepare("dev1", "t2", mixed_changes(), None, True)
        assert len(dry.steps) == 3
        empty = await adapter.prepare("dev1", "t3", [], None, False)
        assert empty.nothing_to_do
        assert writes(rig.sim) == []

    run(go())


# exigence: BRIEF-SIG-1
def test_commit_applies_the_requests_in_plan_order(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)
    changes = mixed_changes()
    planned = mapping_mod.diff_to_requests(mapping_mod.load_mapping(rig.mapping_path), changes, rig.sim.base_url)
    expected = [(r.method, urlsplit(r.url).path) for r in planned]
    assert [m for m, _ in expected] == ["PATCH", "POST", "DELETE"]

    async def go():
        adapter = await rig.open()
        rig.sim.clear_log()
        plan = await adapter.prepare("dev1", "t1", changes, None, False)
        assert writes(rig.sim) == []
        result = await adapter.commit("dev1", "t1", plan.token)
        return plan, result

    plan, result = run(go())
    assert writes(rig.sim) == expected  # in the order of the plan, and nothing else
    assert len(plan.steps) == len(expected)
    for step, (method, path) in zip(plan.steps, expected):
        assert method in step.text and path in step.text
    assert result.steps_applied == 3
    assert result.revert_token
    assert rig.sim.get_resource("/items") == [{"id": "a", "label": "alpha2", "qty": 30},
                                              {"id": "n1", "label": "new", "qty": 9}]


# exigence: NSO-TXN-ATOMIQUE-03
def test_failure_midway_undoes_the_applied_requests_when_rollback_is_inverse(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)

    async def first():
        adapter = await rig.open()
        plan = await adapter.prepare("dev1", "t1", mixed_changes(), None, False)
        rig.sim.fail_next("POST", "/items", 500, count=5)
        rig.sim.clear_log()
        with pytest.raises(AdapterFault) as info:
            await adapter.commit("dev1", "t1", plan.token)
        return info.value

    problem = run(first())
    assert problem.code == FaultCode.UNREACHABLE
    assert problem.effect == FaultEffect.UNCHANGED  # what was applied has been undone
    done = writes(rig.sim)
    assert done[0] == ("PATCH", "/items/a")
    assert ("DELETE", "/items/b") not in done  # the plan stops at the failure
    assert rig.sim.get_resource("/items") == items_data()

    # the undo fails too: the fault says the device was modified (or that nobody knows)
    two = Rig(sim_factory, rand, tmp_path, "two")
    changes = [change("n1", ChangeOp.CREATE, "one", 1), change("n2", ChangeOp.CREATE, "two", 2)]

    async def second():
        adapter = await two.open()
        plan = await adapter.prepare("dev1", "t1", changes, None, False)
        two.sim.fail_next("POST", "/items", 500, count=5, after=1)  # n1 is created, n2 fails
        two.sim.fail_next("DELETE", "/items/n1", 500, count=20)  # and n1 cannot be removed
        with pytest.raises(AdapterFault) as info:
            await adapter.commit("dev1", "t1", plan.token)
        return info.value

    problem = run(second())
    assert problem.effect in (FaultEffect.MODIFIED, FaultEffect.UNCERTAIN)
    assert any(i["id"] == "n1" for i in two.sim.get_resource("/items"))


# exigence: NSO-TXN-ROLLBACK-01
def test_snapshot_rollback_restores_the_whole_resource_with_a_put(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path, rollback="snapshot")

    async def go():
        adapter = await rig.open()
        rig.sim.clear_log()
        plan = await adapter.prepare("dev1", "t1", [settings_change("h2", 9000)], None, False)
        assert {e["path"] for e in rig.sim.log() if e["method"] == "GET"} == {"/settings"}
        assert writes(rig.sim) == []
        result = await adapter.commit("dev1", "t1", plan.token)
        assert rig.sim.get_resource("/settings") == {"hostname": "h2", "mtu": 9000, "extra": "keep-me"}
        rig.sim.set_resource("/settings", {"hostname": "h2", "mtu": 9000})  # the service lost a field meanwhile
        rig.sim.clear_log()
        await adapter.revert("dev1", "t1", result.revert_token)

    run(go())
    assert writes(rig.sim) == [("PUT", "/settings")]
    assert rig.sim.get_resource("/settings") == settings_data()  # the whole saved resource, unmapped field included


# exigence: NSO-TXN-ATOMIQUE-01
def test_rollback_none_makes_the_adapter_best_effort(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path, rollback="none")

    async def go():
        adapter = await rig.open()
        caps = await adapter.describe()
        assert caps.rollback == RollbackStrategy.NONE and caps.atomic_commit is False
        plan, result = await apply(adapter, "t1", [settings_change("h2", 9000)])
        assert result.steps_applied == 1
        with pytest.raises(NotSupported) as info:
            await adapter.revert("dev1", "t1", result.revert_token)
        return info.value

    problem = run(go())
    assert problem.code == FaultCode.NOT_SUPPORTED
    assert rig.sim.get_resource("/settings")["hostname"] == "h2"  # nothing was undone


# exigence: NSO-TXN-ROLLBACK-01
def test_revert_is_idempotent(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)

    async def go():
        adapter = await rig.open()
        _plan, result = await apply(adapter, "t1", mixed_changes())
        assert rig.sim.get_resource("/items") != items_data()
        await adapter.revert("dev1", "t1", result.revert_token)
        assert rig.sim.get_resource("/items") == items_data()
        await adapter.revert("dev1", "t1", result.revert_token)  # again: no error, nothing more to undo
        assert rig.sim.get_resource("/items") == items_data()
        assert await adapter.get_config("dev1", []) == expected_config()

    run(go())


# ------------------------------------------------------------------------------------ fingerprint, state, actions


# exigence: NSO-DEVICE-CHECKSYNC-01
def test_fingerprint_from_etag_header_body_pointer_or_hash(sim_factory, rand, run, tmp_path):
    variants = {
        "etag": {"source": "etag", "url": "{base_url}/items"},
        "header": {"source": "header", "header": "X-Config-Version", "url": "{base_url}/items"},
        "body": {"source": "body_pointer", "pointer": "/meta/revision", "url": "{base_url}/meta"},
        "hash": {"source": "hash"},
    }

    async def go():
        for name, spec in variants.items():
            rig = Rig(sim_factory, rand, tmp_path, name, fingerprint=spec)
            adapter = await rig.open()
            first = await adapter.fingerprint("dev1")
            again = await adapter.fingerprint("dev1")
            assert first.value and first.value == again.value, name  # no change, no movement
            assert first.taken_at_ms > 0
            kind = FingerprintKind.HASH_OF_CONFIG if name == "hash" else FingerprintKind.DEVICE_SIGNATURE
            assert first.kind == kind, name
            if name == "header":
                assert first.value == f"rev-{rig.sim.revision}"
            if name == "body":
                assert first.value == "r-1"
            original = rig.sim.get_resource("/items")
            rig.sim.set_resource("/items", original + [{"id": "z", "label": "zeta", "qty": 1}])
            if name == "body":
                rig.sim.set_resource("/meta", {"meta": {"revision": "r-" + rand(4)}})
            moved = await adapter.fingerprint("dev1")
            assert moved.value != first.value, name
            if name == "header":
                assert moved.value == f"rev-{rig.sim.revision}"
            if name == "hash":
                rig.sim.set_resource("/items", original)
                assert (await adapter.fingerprint("dev1")).value == first.value  # a hash of the content

    run(go())


# exigence: NSO-DEVICE-ARBRE-11
def test_state_endpoints_serve_get_state(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)
    bare = Rig(sim_factory, rand, tmp_path, "bare", state=None)

    async def go():
        adapter = await rig.open()
        assert (await adapter.describe()).state_data
        rig.sim.clear_log()
        everything = await adapter.get_state("dev1", [])
        one = await adapter.get_state("dev1", [STATE])
        with pytest.raises(ValidationFailed):
            await adapter.get_state("dev1", ["/nos-rest-example:no-such-state"])
        none_declared = await bare.open()
        with pytest.raises(NotSupported):
            await none_declared.get_state("dev1", [])
        return everything, one

    everything, one = run(go())
    assert everything == {"nos-rest-example:service-state": {"version": "1.2.3"}}
    assert one == everything
    assert {e["path"] for e in rig.sim.log() if e["status"] == 200} == {"/status"}


# exigence: NSO-DEVICE-ACTION-03
def test_actions_post_to_the_declared_endpoint(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)
    received: list[Any] = []

    def reboot(request: dict[str, Any]) -> tuple[int, Any]:
        received.append(request["json"])
        return 200, {"result": {"accepted": True, "delay": request["json"]["delay"]}}

    rig.sim.set_handler("POST", "/actions/reboot", reboot)

    async def go():
        adapter = await rig.open()
        assert (await adapter.describe()).actions
        output = await adapter.action("dev1", ACTION, {"delay": 5})
        assert output == {"accepted": True, "delay": 5}
        with pytest.raises(ValidationFailed):
            await adapter.action("dev1", "/nos-rest-example:no-such-action", {})
        with pytest.raises(ValidationFailed):
            await adapter.action("dev1", ACTION, {})  # the body needs `delay`
        rig.sim.set_handler("POST", "/actions/reboot", lambda request: (200, {"other": 1}))
        with pytest.raises(ValidationFailed):  # the output is not where the mapping says
            await adapter.action("dev1", ACTION, {"delay": 1})
        rig.sim.set_handler("POST", "/actions/reboot", lambda request: (200, {"result": [1, 2]}))
        with pytest.raises(ValidationFailed):  # and it must be an object
            await adapter.action("dev1", ACTION, {"delay": 1})
        rig.sim.fail_next("POST", "/actions/reboot", 422)
        with pytest.raises(AdapterFault) as info:
            await adapter.action("dev1", ACTION, {"delay": 1})
        return info.value

    problem = run(go())
    assert received == [{"delay": 5}]
    assert problem.code == FaultCode.REJECTED_BY_DEVICE
    assert {e["auth"] for e in rig.sim.log() if e["path"] == "/actions/reboot" and e["status"] == 200} == {"bearer"}


# exigence: NSO-DEVICE-NOTIF-01
def test_shipped_example_mapping_connects_and_declares_a_pollable_notification_url(sim_factory, rand, run):
    token = rand(16)
    sim = make_sim(sim_factory, auth={"scheme": "bearer", "token": token})
    example = REST_DIR / "mappings" / "example.yaml"
    assert mapping_mod.load_mapping(str(example)).notifications.get("url")

    async def connect():
        adapter = await open_adapter(sim, str(example), secret={"token": token})
        return await adapter.describe()

    assert run(connect()).notifications


# exigence: NSO-DEVICE-NOTIF-01
def test_notifications_by_polling_and_by_server_sent_events(sim_factory, rand, run, tmp_path):
    poll = Rig(sim_factory, rand, tmp_path, "poll",
               notifications={"style": "poll", "interval_s": 1, "url": "{base_url}/events", "read_pointer": "/events"})
    sse = Rig(sim_factory, rand, tmp_path, "sse", notifications={"style": "sse", "url": "{base_url}/stream"})
    sse.sim.serve_sse("/stream")
    sse.sim.push_event("/stream", json.dumps({"n": 1}))
    sse.sim.push_event("/stream", json.dumps({"n": 2}), event="alarm")

    async def polling():
        adapter = await poll.open()
        assert (await adapter.describe()).notifications
        stream = adapter.notifications(["dev1"])
        try:
            first = asyncio.ensure_future(stream.__anext__())
            await asyncio.to_thread(poll.sim.wait_for_request, "GET", "/events", 1)  # the baseline is read
            poll.sim.set_resource("/events", {"events": {"counter": 1}})
            one = await asyncio.wait_for(first, GUARD)
            poll.sim.set_resource("/events", {"events": {"counter": 2}})
            two = await asyncio.wait_for(stream.__anext__(), GUARD)
            return one, two
        finally:
            await stream.aclose()

    one, two = run(polling())
    assert json.loads(one.payload_json) == {"counter": 1}  # the baseline (counter 0) is not a notification
    assert json.loads(two.payload_json) == {"counter": 2}
    assert one.device == two.device == "dev1"
    assert 0 < one.sequence < two.sequence
    assert one.time_ms > 0

    async def streaming():
        adapter = await sse.open()
        stream = adapter.notifications(["dev1"])
        try:
            got = [await asyncio.wait_for(stream.__anext__(), GUARD) for _ in range(2)]
            sse.sim.push_event("/stream", json.dumps({"n": 3}))
            got.append(await asyncio.wait_for(stream.__anext__(), GUARD))
            return got
        finally:
            await stream.aclose()

    got = run(streaming())
    assert [json.loads(n.payload_json) for n in got] == [{"n": 1}, {"n": 2}, {"n": 3}]
    assert [n.sequence for n in got] == sorted({n.sequence for n in got}) and got[0].sequence > 0
    assert {n.device for n in got} == {"dev1"}

    other = Rig(sim_factory, rand, tmp_path, "other", notifications={"style": "websocket"})
    unknown = fault_of(run, other.open())  # any other style is refused, naming it
    assert unknown.code == FaultCode.VALIDATION and "websocket" in unknown.message

    quiet = Rig(sim_factory, rand, tmp_path, "quiet")

    async def none_declared():
        adapter = await quiet.open()
        assert not (await adapter.describe()).notifications
        async for _note in adapter.notifications(["dev1"]):
            break

    with pytest.raises(NotSupported):
        run(none_declared())


# ------------------------------------------------------------------------------------ HTTP behaviour


# exigence: NSO-TXN-ATOMIQUE-03
def test_idempotent_methods_are_retried_on_503_and_post_is_not(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)

    async def go():
        adapter = await rig.open()
        rig.sim.clear_log()
        rig.sim.fail_next("GET", "/items", 503)
        assert await adapter.get_config("dev1", []) == expected_config()
        assert rig.sim.count("GET", "/items") == 2

        rig.sim.clear_log()
        rig.sim.fail_next("PUT", "/items/a", 503)
        await apply(adapter, "t-put", [change("a", ChangeOp.REPLACE, "alpha3", 7)])
        assert rig.sim.count("PUT", "/items/a") == 2
        assert rig.sim.get_resource("/items")[0] == {"id": "a", "label": "alpha3", "qty": 7}

        rig.sim.clear_log()
        rig.sim.fail_next("DELETE", "/items/b", 503)
        await apply(adapter, "t-delete", [change("b", ChangeOp.DELETE)])
        assert rig.sim.count("DELETE", "/items/b") == 2
        assert [i["id"] for i in rig.sim.get_resource("/items")] == ["a"]

        rig.sim.clear_log()
        rig.sim.fail_next("POST", "/items", 503)
        with pytest.raises(AdapterFault) as info:
            await apply(adapter, "t-post", [change("n1", ChangeOp.CREATE, "new", 9)])
        return info.value

    problem = run(go())
    assert problem.code == FaultCode.UNREACHABLE
    assert rig.sim.count("POST", "/items") == 1  # a POST that may have been applied is never sent twice


# exigence: NSO-DEVICE-CONNECT-13
def test_http_errors_are_mapped_to_faults(sim_factory, rand, run, tmp_path):
    table = [
        (401, FaultCode.AUTH_FAILED, False),
        (404, FaultCode.REJECTED_BY_DEVICE, False),
        (409, FaultCode.CONFLICT, False),
        (422, FaultCode.REJECTED_BY_DEVICE, False),
        (500, FaultCode.UNREACHABLE, True),
        (503, FaultCode.UNREACHABLE, True),
    ]
    rig = Rig(sim_factory, rand, tmp_path)

    async def failing(prepare) -> AdapterFault:
        adapter = await rig.open()
        rig.sim.clear_faults()
        prepare()
        with pytest.raises(AdapterFault) as info:
            await adapter.get_config("dev1", [])
        return info.value

    for status, code, retryable in table:
        problem = run(failing(lambda status=status: rig.sim.fail_next("GET", "/items", status, count=20)))
        assert problem.code == code, status
        assert problem.retryable is retryable, status
        assert problem.effect == FaultEffect.UNCHANGED
    assert isinstance(run(failing(lambda: rig.sim.fail_next("GET", "/items", 409, count=20))), Conflict)

    cut = run(failing(lambda: rig.sim.drop_next("GET", "/items", count=20)))  # the connection is cut
    assert cut.code == FaultCode.UNREACHABLE and cut.retryable

    gone = make_sim(sim_factory, auth={"scheme": "bearer", "token": rig.token})
    mapping = write_mapping(tmp_path, "gone.yaml")
    port = gone.port
    gone.stop()  # nothing listens any more: the connection is refused

    async def refused():
        adapter = RestAdapter()
        settings = {"mapping": mapping, "base_url": f"http://127.0.0.1:{port}", "allow_insecure_http": True,
                    "timeout_s": 10}
        await adapter.connect("dev1", "127.0.0.1", port, settings, Credentials("", {"token": rig.token.encode()}))
        await adapter.get_config("dev1", [])

    assert fault_of(run, refused()).code == FaultCode.UNREACHABLE


# exigence: BRIEF-SEC-1
def test_redirect_to_another_host_is_refused(sim_factory, rand, run, tmp_path):
    rig = Rig(sim_factory, rand, tmp_path)
    elsewhere = make_sim(sim_factory)

    async def read():
        adapter = await rig.open()
        await adapter.get_config("dev1", [])

    rig.sim.redirect_next("GET", "/items", f"{elsewhere.base_url}/items", count=5)
    problem = fault_of(run, read())
    assert problem.code == FaultCode.REJECTED_BY_DEVICE
    assert elsewhere.log() == []  # nothing, and above all not the bearer token, went to the other host
    assert rig.sim.count("GET", "/items") == 1  # the redirect is not tried again

    rig.sim.clear_log()
    rig.sim.clear_faults()
    rig.sim.redirect_next("GET", "/items", "/items-moved", status=307, count=5)
    assert fault_of(run, read()).code == FaultCode.REJECTED_BY_DEVICE
    assert rig.sim.count("GET", "/items-moved") == 0  # redirects are not followed at all


# exigence: BRIEF-SEC-1
def test_response_size_limit_is_enforced_while_reading(sim_factory, rand, run, tmp_path):
    limit = mapping_mod.MAX_RESPONSE_BYTES
    rig = Rig(sim_factory, rand, tmp_path)
    rig.sim.serve_endless("/items")  # a body without end

    async def read(rig_: Rig):
        adapter = await rig_.open()
        await adapter.get_config("dev1", [])

    problem = fault_of(run, read(rig))
    assert problem.code == FaultCode.VALIDATION
    assert rig.sim.endless_bytes < 4 * limit  # the reading stopped near the limit, not at the end of the stream

    declared = Rig(sim_factory, rand, tmp_path, "declared")
    declared.sim.serve_endless("/items", declared_length=4 * 1024**3)  # a body that announces too much
    problem = fault_of(run, read(declared))
    assert problem.code == FaultCode.VALIDATION
    assert declared.sim.endless_bytes == 0


# ------------------------------------------------------------------------------------ package, process, kit


# exigence: NSO-DEVICE-NEDID-02
def test_launcher_serves_the_protocol_and_the_package_is_valid(sim_factory, rand, process_factory, tmp_path):
    manifest = yaml.safe_load((REST_DIR / "adapter.yaml").read_text(encoding="utf-8"))
    assert set(manifest) <= {"name", "version", "protocol", "runtime", "yang_dir", "readme", "settings_schema"}
    assert manifest["name"] == "rest"
    assert re.fullmatch(r"\d+\.\d+\.\d+", str(manifest["version"]))
    assert manifest["protocol"] == "nos.adapter.v1"
    assert manifest["runtime"]["type"] == "process"
    for relative in (manifest["runtime"]["executable"], manifest["yang_dir"]):
        assert not os.path.isabs(relative) and ".." not in Path(relative).parts
    launcher = REST_DIR / manifest["runtime"]["executable"]
    assert launcher == REST_DIR / "bin" / "nos-rest-adapter"
    assert launcher.is_file() and os.access(launcher, os.X_OK)
    assert launcher.read_text(encoding="utf-8").startswith("#!")
    schema = manifest["settings_schema"]
    wanted = {"mapping": "string", "base_url": "string", "verify_tls": "boolean", "timeout_s": "number",
              "auth": "string", "token_url": "string", "ca_file": "string", "allow_insecure_http": "boolean"}
    for key, kind in wanted.items():
        assert schema[key]["type"] == kind, key
    assert schema["mapping"]["required"] is True and schema["base_url"]["required"] is True
    modules = {re.search(r"^module\s+([\w.-]+)", p.read_text(encoding="utf-8"), re.M).group(1)
               for p in (REST_DIR / manifest["yang_dir"]).glob("*.yang")}
    assert "nos-rest-example" in modules
    assert (REST_DIR / "README.md").read_text(encoding="utf-8").strip()
    assert yaml.safe_load((REST_DIR / "mappings" / "example.yaml").read_text(encoding="utf-8"))["auth"]

    rig = Rig(sim_factory, rand, tmp_path)
    proc = process_factory()
    described = proc.call("Describe", pb.DescribeRequest())
    assert not described.HasField("fault"), described.fault.message
    assert described.capabilities.adapter_name == "rest"
    assert described.capabilities.protocol_version == 1
    assert described.capabilities.atomic_commit is False
    assert proc.call("Ping", pb.PingRequest()) is not None
    settings = {"mapping": rig.mapping_path, "base_url": rig.sim.base_url, "allow_insecure_http": True, "timeout_s": 10}
    answer = proc.connect("dev1", ("127.0.0.1", rig.sim.port), settings, {"token": rig.token.encode()})
    assert not answer.HasField("fault"), answer.fault.message
    data = proc.get_config("dev1")
    assert not data.HasField("fault"), data.fault.message
    assert json.loads(data.data_json) == expected_config()
    assert rig.token not in proc.stderr_text()
    assert proc.proc is not None and proc.proc.poll() is None


# exigence: BRIEF-TEST-4
def test_adapter_passes_the_conformance_kit_against_the_simulator(sim_factory, rand, tmp_path):
    token = rand(16)
    sim = make_sim(sim_factory, auth={"scheme": "bearer", "token": token}, pages={"style": "link_header", "size": 1})
    path = write_mapping(tmp_path)
    scenario = Scenario(
        device="dev1",
        address="127.0.0.1",
        port=sim.port,
        settings={"mapping": path, "base_url": sim.base_url, "allow_insecure_http": True, "timeout_s": 10},
        username="",
        secrets={"token": token.encode()},
        changes=[(f"{ITEM}[id='a']", int(ChangeOp.MERGE), json.dumps({"id": "a", "name": "alpha2", "quantity": 30}))],
    )
    assert run_kit(RestAdapter, scenario) == []
    assert sim.get_resource("/items") == items_data()  # the kit's revert left the service as it was
