"""The REST adapter: a declarative mapping drives HTTP calls for any REST service."""

from __future__ import annotations

import asyncio
import hashlib
import itertools
import json
import os
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, AsyncIterator
from urllib.parse import urlsplit

from nos_adapter import (
    Adapter,
    Capabilities,
    Change,
    ChangeOp,
    CommitResult,
    Credentials,
    FaultCode,
    FaultEffect,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    Notification,
    NotificationKind,
    Plan,
    RollbackStrategy,
)
from nos_adapter.errors import (
    AdapterFault,
    NotConnected,
    NotSupported,
    ValidationFailed,
)
from nos_rest import paging
from nos_rest.auth import SCHEMES, Authenticator
from nos_rest.client import HttpResponse, LineStream, RestClient, fault_for_status, get_header
from nos_rest.mapping import (
    AUTHS,
    MAX_RESPONSE_DEPTH,
    Resource,
    RestMapping,
    RestRequest,
    _change_variables,
    _find,
    _json_variables,
    _plan_order,
    build_request,
    diff_to_requests,
    lift_leaf_changes,
    load_mapping,
    parse_container_response,
    parse_list_response,
    validate_base_url,
)
from nos_rest.pointer import get_pointer, parse_pointer
from nos_rest.templates import exceeds_depth, parse_instance_path, plain_path, render_header, render_url

ADAPTER_VERSION = "0.1.0"
MAX_PREPARED = 256
MAX_REVERTS = 1024
RETRY_DELAYS = (0.2, 0.5)
RETRY_STATUSES = (502, 503, 504)
IDEMPOTENT = ("GET", "HEAD", "PUT", "DELETE", "OPTIONS")
DEFAULT_POLL_S = 30.0
MAX_EVENT_BYTES = 1024 * 1024
MAX_NOTE_TEXT = 200
SIGNATURE = FingerprintKind.DEVICE_SIGNATURE
CONFIG_HASH = FingerprintKind.HASH_OF_CONFIG

SETTINGS_SCHEMA: dict[str, dict[str, Any]] = {
    "mapping": {"type": "string", "required": True},
    "base_url": {"type": "string", "required": True},
    "verify_tls": {"type": "boolean", "required": False},
    "timeout_s": {"type": "number", "required": False},
    "auth": {"type": "string", "required": False},
    "token_url": {"type": "string", "required": False},
    "ca_file": {"type": "string", "required": False},
    "allow_insecure_http": {"type": "boolean", "required": False},
}

_ROLLBACKS = {
    "inverse": RollbackStrategy.INVERSE_COMMANDS,
    "snapshot": RollbackStrategy.SNAPSHOT_RESTORE,
    "none": RollbackStrategy.NONE,
}


def _clean(text: Any, limit: int = MAX_NOTE_TEXT) -> str:
    """Short text without control characters, safe to send to NOS."""
    return "".join(c if c >= " " and c != "\x7f" else " " for c in str(text))[:limit]


# ---------------------------------------------------------------------------------------- settings


@dataclass
class _Settings:
    mapping: str
    base_url: str
    timeout_s: float
    auth: str | None
    token_url: str
    ca_file: str
    allow_insecure_http: bool


def _setting(settings: dict[str, Any], name: str, kind: type | tuple, default: Any = None) -> Any:
    value = settings.get(name)
    if value is None:
        return default
    if not isinstance(value, kind) or (kind is not bool and isinstance(value, bool)):
        raise ValidationFailed(f"setting {name} has the wrong type")
    return value


def _parse_settings(settings: dict[str, Any]) -> _Settings:
    if not isinstance(settings, dict):
        raise ValidationFailed("settings must be a JSON object")
    if _setting(settings, "verify_tls", bool, True) is not True:
        raise ValidationFailed("setting verify_tls: false is refused; use ca_file to trust a private certificate")
    mapping = _setting(settings, "mapping", str, "")
    base_url = _setting(settings, "base_url", str, "")
    if not mapping:
        raise ValidationFailed("setting mapping is required")
    if not base_url:
        raise ValidationFailed("setting base_url is required")
    insecure = _setting(settings, "allow_insecure_http", bool, False)
    timeout = _setting(settings, "timeout_s", (int, float), 10)
    if not 0 < timeout <= 300:
        raise ValidationFailed("setting timeout_s must be a number from 0 to 300")
    auth = _setting(settings, "auth", str, None)
    if auth is not None and auth not in AUTHS:
        raise ValidationFailed("setting auth must be one of: " + ", ".join(AUTHS))
    ca_file = _setting(settings, "ca_file", str, "")
    if ca_file and not os.path.isfile(ca_file):
        raise ValidationFailed("setting ca_file: the file does not exist")
    return _Settings(
        mapping=mapping,
        base_url=validate_base_url(base_url, insecure),
        timeout_s=float(timeout),
        auth=auth,
        token_url=_setting(settings, "token_url", str, ""),
        ca_file=ca_file,
        allow_insecure_http=insecure,
    )


# ---------------------------------------------------------------------------------------- session


class _Session:
    """Sends the requests of one device: authentication, retries, status checks."""

    def __init__(self, client: RestClient, auth: Authenticator) -> None:
        self.client = client
        self.auth = auth

    async def send(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        success_codes: list[int] | tuple[int, ...] = (200,),
        *,
        absent_ok: bool = False,
    ) -> HttpResponse | None:
        """Send one request and check its status; a 404 gives None when `absent_ok`."""
        attempts = 1 + (len(RETRY_DELAYS) if method in IDEMPOTENT else 0)
        sent = {"Content-Type": "application/json"} if body else {}
        for name, value in (headers or {}).items():
            sent = {k: v for k, v in sent.items() if k.lower() != name.lower()}
            sent[name] = value
        attempt, renewed = 0, False
        while True:
            response: HttpResponse | None = None
            try:
                response = await self.client.request(method, url, {**sent, **await self.auth.headers()}, body)
            except AdapterFault as fault:
                if fault.code not in (FaultCode.UNREACHABLE, FaultCode.TIMEOUT) or attempt + 1 >= attempts:
                    raise
            if response is not None:
                if response.status == 401 and self.auth.can_renew and not renewed:
                    renewed = True
                    self.auth.invalidate()
                    continue
                if response.status in RETRY_STATUSES and attempt + 1 < attempts:
                    pass
                else:
                    if response.status == 404 and absent_ok:
                        return None
                    problem = fault_for_status(response.status, success_codes)
                    if problem is not None:
                        raise problem
                    return response
            await asyncio.sleep(RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)])
            attempt += 1

    async def open_stream(self, url: str) -> LineStream:
        """Open a server-sent event stream; one new token is asked for after a 401."""
        renewed = False
        while True:
            try:
                headers = {**await self.auth.headers(), "Cache-Control": "no-cache"}
                return await self.client.open_stream(url, headers)
            except AdapterFault as fault:
                if fault.code != FaultCode.AUTH_FAILED or not self.auth.can_renew or renewed:
                    raise
                renewed = True
                self.auth.invalidate()

    async def close(self) -> None:
        await self.client.close()
        await self.auth.close()


# ---------------------------------------------------------------------------------------- plans


@dataclass
class _Undo:
    """The request that puts one applied step back (None `request`: nothing to undo)."""

    request: RestRequest | None
    text: str = ""


_UNRESTORABLE = _Undo(None, "no way to undo")


@dataclass
class _Prepared:
    token: str
    requests: list[RestRequest]
    undo: list[_Undo | None]


@dataclass
class _Reverts:
    token: str
    undo: list[_Undo | None]
    done: bool = False


@dataclass
class _Device:
    name: str
    mapping: RestMapping
    base_url: str
    session: _Session
    rollback: str
    prepared: OrderedDict = field(default_factory=OrderedDict)
    reverts: OrderedDict = field(default_factory=OrderedDict)


def _remember(store: OrderedDict, key: str, value: Any, limit: int) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > limit:
        store.popitem(last=False)


def _step_text(request: RestRequest) -> str:
    return _clean(f"{request.method} {urlsplit(request.url).path}")


def _decode(body: bytes) -> Any:
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        raise ValidationFailed("the response is not valid JSON") from None
    if exceeds_depth(document, MAX_RESPONSE_DEPTH):
        raise ValidationFailed(f"the response is nested more than {MAX_RESPONSE_DEPTH} levels")
    return document


def _wrap(items: list[Any], pointer: str) -> bytes:
    """Build a document that holds `items` at `pointer`, so that the mapping parser can read it."""
    document: Any = items
    for token in reversed(parse_pointer(pointer)):
        if token == "0":
            document = [document]
        elif token.isdigit() or token == "-":
            raise ValidationFailed("a list read_pointer with an array index is not supported")
        else:
            document = {token: document}
    return json.dumps(document).encode("utf-8")


# ---------------------------------------------------------------------------------------- reading


class _Reader:
    """Reads mapped resources into RFC 7951 JSON."""

    def __init__(self, device: _Device) -> None:
        self.device = device

    async def _read_one(self, resource: Resource, variables: dict[str, Any]) -> list[dict] | dict | None:
        device = self.device
        mapping, base = device.mapping, device.base_url
        if "list" in resource.operations:
            request = build_request(mapping, resource.path, "list", base, variables)
            operation = resource.operations["list"]

            async def fetch(url: str) -> HttpResponse:
                response = await device.session.send(request.method, url, request.headers, b"", request.success_codes)
                assert response is not None
                return response

            items = await paging.fetch_all(request.url, mapping.pagination, fetch, operation.read_pointer)
            body = _wrap(items, mapping.pagination.options.get("items_pointer", operation.read_pointer))
            return parse_list_response(mapping, resource.path, body, max_bytes=paging.MAX_TOTAL_BYTES)
        if "get" in resource.operations and not resource.key:
            request = build_request(mapping, resource.path, "get", base, variables)
            response = await device.session.send(request.method, request.url, request.headers, b"", request.success_codes)
            assert response is not None
            return parse_container_response(mapping, resource.path, response.body)
        return None

    async def read(self, resources: list[Resource], wanted: list[str]) -> dict[str, Any]:
        """Read the resources of `resources` that match `wanted` (all when empty), with their ancestors."""
        selected = [r for r in resources if self._matches(r.path, wanted)]
        if wanted and not selected:
            raise ValidationFailed("no mapped resource matches the requested path")
        chosen = set(r.path for r in selected)
        for resource in resources:
            if any(p.startswith(resource.path + "/") for p in chosen):
                chosen.add(resource.path)
        root: dict[str, Any] = {}
        holders: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
        def rank(r: Resource) -> int:
            return sum(1 for o in resources if r.path.startswith(o.path + "/"))

        for resource in sorted((r for r in resources if r.path in chosen), key=rank):
            parents = [r for r in resources if resource.path.startswith(r.path + "/")]
            parent = max(parents, key=lambda r: len(r.path)) if parents else None
            contexts = [({}, {})] if parent is None else holders.get(parent.path, [])
            names = resource.path.split("/")[1:]
            for holder, inherited in contexts:
                value = await self._read_one(resource, inherited)
                if value is None:
                    continue
                if parent is None:
                    holder = root
                    for name in names[:-1]:
                        holder = holder.setdefault(name, {})
                if isinstance(value, list):
                    if value:
                        holder[names[-1]] = value
                    for entry in value:
                        keys = {k: entry[k] for k in resource.key if k in entry}
                        holders.setdefault(resource.path, []).append((entry, {**inherited, **keys}))
                else:
                    holder[names[-1]] = value
                    holders.setdefault(resource.path, []).append((value, inherited))
        return root

    @staticmethod
    def _matches(path: str, wanted: list[str]) -> bool:
        if not wanted:
            return True
        return any(path == w or path.startswith(w + "/") or w.startswith(path + "/") for w in wanted)


def _normalize_paths(paths: list[str]) -> list[str]:
    if not isinstance(paths, (list, tuple)):
        raise ValidationFailed("the path filter must be a list")
    return [plain_path(parse_instance_path(p)) for p in paths]


# ---------------------------------------------------------------------------------------- adapter


class RestAdapter(Adapter):
    """Adapter whose behaviour comes from the mapping file named in `settings.mapping`."""

    def __init__(self) -> None:
        self._devices: dict[str, _Device] = {}
        self._last: str | None = None
        self._sequence = itertools.count(1)

    def __repr__(self) -> str:
        return f"RestAdapter(devices={len(self._devices)})"

    def _device(self, name: str) -> _Device:
        found = self._devices.get(name)
        if found is None:
            raise NotConnected("no REST session is open for this device")
        return found

    # ------------------------------------------------------------------ session

    async def describe(self) -> Capabilities:
        """Declare `atomic_commit=False` and the rollback strategy of the mapping."""
        caps = Capabilities(
            adapter_name="rest",
            adapter_version=ADAPTER_VERSION,
            protocol_version=1,
            atomic_commit=False,
            needs_full_config=True,  # a change of one leaf is sent as the whole wanted entry
            rollback=RollbackStrategy.INVERSE_COMMANDS,  # the default of a mapping, until a device says otherwise
            settings_schema_json=json.dumps(SETTINGS_SCHEMA, sort_keys=True),
        )
        device = self._devices.get(self._last or "")
        if device is None and self._devices:
            device = next(iter(self._devices.values()))
        if device is not None:
            mapping = device.mapping
            caps.rollback = _ROLLBACKS[mapping.rollback]
            caps.fingerprint = self._fingerprint_kind(mapping)
            caps.fingerprint_cheap = caps.fingerprint == SIGNATURE
            caps.notifications = bool(mapping.notifications)
            caps.state_data = bool(mapping.state)
            caps.actions = bool(mapping.actions)
        return caps

    @staticmethod
    def _fingerprint_kind(mapping: RestMapping) -> FingerprintKind:
        spec = mapping.fingerprint
        if spec.source != "hash" and "url" in spec.options:
            return SIGNATURE
        return CONFIG_HASH

    async def connect(
        self, device: str, address: str, port: int, settings: dict[str, Any], credentials: Credentials
    ) -> None:
        """Load the mapping, build the client and authenticator of `device`."""
        parsed = _parse_settings(settings)
        mapping = load_mapping(parsed.mapping)
        scheme = parsed.auth or mapping.auth
        if scheme not in SCHEMES:
            raise ValidationFailed("auth must be one of: " + ", ".join(SCHEMES))
        spec = mapping.notifications
        if spec and "url" not in spec:
            raise ValidationFailed("notifications: the key url is required")
        auth = Authenticator(
            scheme,
            credentials,
            {
                "token_url": parsed.token_url,
                "ca_file": parsed.ca_file,
                "timeout_s": parsed.timeout_s,
                "allow_insecure_http": parsed.allow_insecure_http,
            },
        )
        client = RestClient(parsed.base_url, True, parsed.timeout_s, ca_file=parsed.ca_file or None)
        previous = self._devices.pop(device, None)
        if previous is not None:
            await previous.session.close()
        self._devices[device] = _Device(device, mapping, parsed.base_url, _Session(client, auth), mapping.rollback)
        self._last = device

    async def disconnect(self, device: str) -> None:
        """Close the client of `device`."""
        found = self._devices.pop(device, None)
        if self._last == device:
            self._last = next(iter(self._devices), None)
        if found is not None:
            await found.session.close()

    # ------------------------------------------------------------------ reading

    async def get_config(self, device: str, filter: list[str]) -> dict[str, Any]:
        """Read configuration resources."""
        dev = self._device(device)
        wanted = _normalize_paths(filter)
        return await _Reader(dev).read(dev.mapping.resources, wanted)

    async def get_state(self, device: str, paths: list[str]) -> dict[str, Any]:
        """Read state endpoints."""
        dev = self._device(device)
        if not dev.mapping.state:
            raise NotSupported("the mapping declares no state endpoint")
        return await _Reader(dev).read(dev.mapping.state, _normalize_paths(paths))

    # ------------------------------------------------------------------ transactions

    async def _previous(self, dev: _Device, resource: Resource, variables: dict[str, Any]) -> tuple[bool, Any]:
        """Read one resource before a change: `(present, JSON value)`; a 404 means absent."""
        request = build_request(dev.mapping, resource.path, "get", dev.base_url, variables)
        response = await dev.session.send(
            request.method, request.url, request.headers, b"", request.success_codes, absent_ok=True
        )
        if response is None:
            return False, None
        operation = resource.operations["get"]
        return True, get_pointer(_decode(response.body), operation.read_pointer)

    @staticmethod
    def _undo_request(
        dev: _Device, resource: Resource, names: tuple[str, ...], variables: dict[str, Any], body: bytes, extra: tuple[int, ...]
    ) -> _Undo | None:
        for name in names:
            operation = resource.operations.get(name)
            if operation is None:
                continue
            values = _json_variables(resource, variables)
            request = RestRequest(
                method=operation.method,
                url=render_url(operation.url, dev.base_url, values),
                body=body,
                headers={k: render_header(v, values) for k, v in operation.headers.items()},
                success_codes=list(operation.success_codes) + list(extra),
            )
            return _Undo(request, _step_text(request))
        return None

    async def prepare(
        self,
        device: str,
        transaction_id: str,
        changes: list[Change],
        desired_config: dict[str, Any] | None,
        dry_run: bool,
    ) -> Plan:
        """Build the HTTP plan and read the previous values."""
        dev = self._device(device)
        token = "" if dry_run else secrets.token_hex(16)
        if not changes:
            return Plan(token=token, nothing_to_do=True)
        mapping = dev.mapping
        changes = lift_leaf_changes(mapping, changes, desired_config)
        ordered = sorted(changes, key=_plan_order)
        requests = diff_to_requests(mapping, changes, dev.base_url)
        undo: list[_Undo | None] = []
        warnings: list[str] = []
        cache: dict[str, tuple[bool, Any]] = {}
        for change, request in zip(ordered, requests):
            steps = parse_instance_path(change.path)
            resource = _find(mapping, plain_path(steps), ("resources",))
            variables = _change_variables(mapping, steps, resource, "")
            if "get" not in resource.operations:
                undo.append(None)
                warnings.append(_clean(f"no way to read the previous value of {resource.path}"))
                continue
            key = resource.path + "|" + json.dumps(variables, sort_keys=True, default=str)
            if key not in cache:
                cache[key] = await self._previous(dev, resource, variables)
            present, value = cache[key]
            undo.append(self._build_undo(dev, resource, change, variables, present, value))
        if not dry_run:
            plan = _Prepared(token, requests, undo)
            _remember(dev.prepared, transaction_id, plan, MAX_PREPARED)
        return Plan(
            token=token,
            steps=[NativeStep(_step_text(r)) for r in requests],
            nothing_to_do=False,
            warnings=warnings,
        )

    def _build_undo(
        self, dev: _Device, resource: Resource, change: Change, variables: dict[str, Any], present: bool, value: Any
    ) -> _Undo | None:
        deleting = change.op in (ChangeOp.DELETE, ChangeOp.REMOVE)
        if not present:
            if deleting:
                return _Undo(None, "already absent")
            return self._undo_request(dev, resource, ("delete",), variables, b"", (404,))
        body = json.dumps(value).encode("utf-8")
        if deleting:
            return self._undo_request(dev, resource, ("create", "replace"), variables, body, (409,))
        return self._undo_request(dev, resource, ("replace", "update"), variables, body, ())

    async def _run_undo(self, dev: _Device, undo: _Undo | None) -> bool:
        """Send one undo request; True when the step is back where it was."""
        if undo is None:
            return False
        if undo.request is None:
            return True
        request = undo.request
        try:
            await dev.session.send(request.method, request.url, request.headers, request.body, request.success_codes)
        except AdapterFault:
            return False
        except Exception:  # noqa: BLE001 - an undo must never raise out of the recovery
            return False
        return True

    async def commit(self, device: str, transaction_id: str, token: str) -> CommitResult:
        """Send the planned requests."""
        dev = self._device(device)
        plan = dev.prepared.get(transaction_id)
        if plan is None or not secrets.compare_digest(plan.token, str(token)):
            raise ValidationFailed("the plan is unknown or was already used")
        del dev.prepared[transaction_id]
        applied: list[int] = []
        for index, request in enumerate(plan.requests):
            try:
                await dev.session.send(request.method, request.url, request.headers, request.body, request.success_codes)
            except AdapterFault as fault:
                await self._recover(dev, transaction_id, plan, applied, index, fault)
                raise
            except Exception:  # noqa: BLE001 - anything else is an internal fault, after the same recovery
                fault = AdapterFault("unexpected failure while sending a request", code=FaultCode.INTERNAL)
                await self._recover(dev, transaction_id, plan, applied, index, fault)
                raise fault from None
            applied.append(index)
        revert_token = secrets.token_hex(16)
        _remember(dev.reverts, transaction_id, _Reverts(revert_token, list(plan.undo)), MAX_REVERTS)
        return CommitResult(revert_token=revert_token, steps_applied=len(applied))

    async def _recover(
        self, dev: _Device, transaction_id: str, plan: _Prepared, applied: list[int], failed: int, fault: AdapterFault
    ) -> None:
        """Undo the applied steps (and the failed one when its outcome is unknown); set the effect of `fault`."""
        unknown = fault.code in (FaultCode.UNREACHABLE, FaultCode.TIMEOUT, FaultCode.INTERNAL)
        if dev.rollback == "none":
            fault.effect = FaultEffect.MODIFIED if applied else (FaultEffect.UNCERTAIN if unknown else FaultEffect.UNCHANGED)
            return
        upto = failed + (1 if unknown else 0)
        clean = True
        for index in ([failed] if unknown else []) + list(reversed(applied)):
            if not await self._run_undo(dev, plan.undo[index]):
                clean = False
        if clean:
            fault.effect = FaultEffect.UNCHANGED
        else:
            fault.effect = FaultEffect.MODIFIED if applied else FaultEffect.UNCERTAIN
            _remember(dev.reverts, transaction_id, _Reverts("", list(plan.undo[:upto])), MAX_REVERTS)

    async def abort(self, device: str, transaction_id: str, token: str) -> None:
        """Drop the plan."""
        dev = self._device(device)
        plan = dev.prepared.get(transaction_id)
        if plan is not None and secrets.compare_digest(plan.token, str(token)):
            del dev.prepared[transaction_id]

    async def revert(self, device: str, transaction_id: str, revert_token: str) -> None:
        """Undo according to the mapping rollback strategy."""
        dev = self._device(device)
        if dev.rollback == "none":
            raise NotSupported("the mapping declares rollback none: nothing can be undone")
        record = dev.reverts.get(transaction_id)
        if record is None or not secrets.compare_digest(record.token, str(revert_token)):
            raise ValidationFailed("the revert token is unknown")
        if record.done:
            return
        failed = False
        for undo in reversed(record.undo):
            if not await self._run_undo(dev, undo):
                failed = True
        if failed:
            raise AdapterFault(
                "some steps could not be undone", code=FaultCode.UNREACHABLE, effect=FaultEffect.MODIFIED, retryable=True
            )
        record.done = True
        record.undo = []

    # ------------------------------------------------------------------ fingerprint and actions

    async def fingerprint(self, device: str) -> FingerprintValue:
        """ETag, header, body pointer or hash, as the mapping says."""
        dev = self._device(device)
        spec = dev.mapping.fingerprint
        kind = self._fingerprint_kind(dev.mapping)
        now = int(time.time() * 1000)
        if kind == CONFIG_HASH:
            config = await _Reader(dev).read(dev.mapping.resources, [])
            text = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            return FingerprintValue(kind, hashlib.sha256(text.encode("ascii")).hexdigest(), now)
        url = render_url(spec.options["url"], dev.base_url, {})
        response = await dev.session.send("GET", url, {}, b"", (200,))
        assert response is not None
        if spec.source == "etag":
            value: Any = get_header(response.headers, "ETag")
        elif spec.source == "header":
            value = get_header(response.headers, spec.options["header"])
        else:
            value = get_pointer(_decode(response.body), spec.options["pointer"])
            if not isinstance(value, str):
                value = json.dumps(value, sort_keys=True)
        if not value:
            raise ValidationFailed("the fingerprint source holds no value")
        return FingerprintValue(kind, _clean(value, 512), now)

    async def action(self, device: str, path: str, input: dict[str, Any]) -> dict[str, Any]:
        """Run an action declared in the mapping."""
        dev = self._device(device)
        if not isinstance(input, dict):
            raise ValidationFailed("the action input must be a JSON object")
        resource = _find(dev.mapping, plain_path(parse_instance_path(path)), ("actions",))
        variables = {name.rsplit(":", 1)[-1]: value for name, value in input.items()}
        request = build_request(dev.mapping, resource.path, "call", dev.base_url, variables)
        response = await dev.session.send(request.method, request.url, request.headers, request.body, request.success_codes)
        assert response is not None
        pointer = resource.operations["call"].read_pointer
        if not response.body.strip():
            if pointer:
                raise ValidationFailed("the action answered without a body")
            return {}
        output = get_pointer(_decode(response.body), pointer)
        if not isinstance(output, dict):
            raise ValidationFailed("the action output is not a JSON object")
        return output

    # ------------------------------------------------------------------ notifications

    def notifications(self, devices: list[str]) -> AsyncIterator[Notification]:
        """Poll or SSE streams only; other styles are reported as not supported."""
        names = list(devices) or list(self._devices)
        if not names:
            raise NotConnected("no REST session is open")
        for name in names:
            if not self._device(name).mapping.notifications:
                raise NotSupported("the mapping declares no notification source")
        return self._stream(names)

    async def _stream(self, names: list[str]) -> AsyncIterator[Notification]:
        queue: asyncio.Queue[Notification] = asyncio.Queue(maxsize=1000)
        tasks = [asyncio.ensure_future(self._produce(name, queue)) for name in names]
        try:
            while True:
                yield await queue.get()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def _note(self, device: str, payload: str, text: str = "") -> Notification:
        return Notification(
            device=device,
            sequence=next(self._sequence),
            time_ms=int(time.time() * 1000),
            kind=NotificationKind.EVENT,
            payload_json=payload,
            native_text=_clean(text),
        )

    async def _produce(self, name: str, queue: asyncio.Queue) -> None:
        dev = self._devices.get(name)
        if dev is None:
            return
        style = dev.mapping.notifications.get("style")
        while self._devices.get(name) is dev:
            try:
                if style == "sse":
                    await self._follow_events(dev, queue)
                else:
                    await self._poll(dev, queue)
            except AdapterFault:
                pass
            await asyncio.sleep(1.0)

    async def _poll(self, dev: _Device, queue: asyncio.Queue) -> None:
        spec = dev.mapping.notifications
        interval = float(spec.get("interval_s", DEFAULT_POLL_S))
        pointer = spec.get("read_pointer", "")
        url = render_url(spec["url"], dev.base_url, {})
        baseline: Any = None
        have_baseline = False
        while self._devices.get(dev.name) is dev:
            try:
                response = await dev.session.send("GET", url, {}, b"", (200,))
                assert response is not None
                value = get_pointer(_decode(response.body), pointer)
                if not have_baseline:
                    baseline, have_baseline = value, True
                elif value != baseline:
                    baseline = value
                    await queue.put(self._note(dev.name, json.dumps(value)))
            except AdapterFault:
                pass
            await asyncio.sleep(interval)

    async def _follow_events(self, dev: _Device, queue: asyncio.Queue) -> None:
        url = render_url(dev.mapping.notifications["url"], dev.base_url, {})
        stream = await dev.session.open_stream(url)
        event, data, size = "", [], 0
        try:
            while True:
                raw = await stream.readline()
                if raw is None:
                    return
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line == "":
                    if data:
                        await queue.put(self._note(dev.name, self._payload("\n".join(data)), event))
                    event, data, size = "", [], 0
                    continue
                if line.startswith(":"):
                    continue
                field_name, _, rest = line.partition(":")
                rest = rest[1:] if rest.startswith(" ") else rest
                if field_name == "data":
                    size += len(rest) + 1
                    if size > MAX_EVENT_BYTES:
                        raise ValidationFailed("an event of the stream is too large")
                    data.append(rest)
                elif field_name == "event":
                    event = rest
        finally:
            stream.close()

    @staticmethod
    def _payload(data: str) -> str:
        try:
            json.loads(data)
            return data
        except (ValueError, RecursionError):
            return json.dumps(data)
