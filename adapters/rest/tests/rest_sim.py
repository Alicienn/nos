"""A small invented REST service for the REST adapter tests (WP1123T). Standard library only.

It listens on `127.0.0.1` with a port chosen by the system (optionally with TLS), serves JSON resources,
checks authentication (basic, bearer, OAuth 2 client credentials), pages collections (Link header, cursor,
offset), answers with ETag and a version header, and can be told to fail: a status, a dropped connection,
a redirect, an endless body, a declared huge body, a server-sent event stream. The data are invented and
generic; the service uses a project-authored synthetic model.

API (fixed by the WP1123T package):

    sim = RestSim(auth=..., pages=..., resources=...).start()
    sim.base_url, sim.port
    sim.fail_next(method, path, status, count=1)      # the next `count` matching requests get `status`
    sim.set_resource(path, json_value) / sim.get_resource(path)
    sim.log()                                         # one dict per request, never a secret
    sim.stop()

Resources. A path whose value is a list is a collection of objects with an `id`: `GET path` answers
`{"items": [...]}` (paged when `pages` is set), `POST path` adds an object (201, 409 when the id exists),
and `GET|PUT|PATCH|DELETE path/<id>` work on one object (404 when it is missing). A path whose value is an
object is a plain resource: `GET`, `PUT` (replace) and `PATCH` (merge). Every answer carries an `ETag`
(`"v<revision>"`) and `X-Config-Version: rev-<revision>`; the revision grows with each change.

Auth. `None` (open), `{"scheme": "basic", "username", "password"}`, `{"scheme": "bearer", "token"}` or
`{"scheme": "oauth2", "client_id", "client_secret", "token_path": "/oauth/token", "expires_in": 3600}`.
An OAuth 2 token stays valid until `revoke_tokens()` whatever `expires_in` says (it is only reported).

Pages. `{"style": "link_header", "size": 2}` (query `page`), `{"style": "cursor", "size": 2}` (query
`cursor`, `limit`; body key `next`), `{"style": "offset", "size": 2}` (query `offset`, `limit`; body key
`total`).

Log entries: `{"seq", "method", "path", "query", "status", "auth"}` where `auth` is `none`, `basic`,
`bearer`, `client` (token endpoint), `bad` or `missing`. Bodies and header values are never recorded.
"""

from __future__ import annotations

import base64
import copy
import http.server
import json
import secrets
import socket
import ssl
import threading
from typing import Any, Callable
from urllib.parse import parse_qs, quote, unquote, urlsplit

ENDLESS_CAP = 256 * 1024 * 1024
GUARD_SECONDS = 60.0
_CHUNK = b'{"id": "filler", "label": "' + b"x" * 65000 + b'"},'


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64
    sim: "RestSim"

    def handle_error(self, request: Any, client_address: Any) -> None:  # noqa: D401 - silent on purpose
        """A failed TLS handshake or a dropped connection is a normal event here."""


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _Server

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """No console output."""

    def setup(self) -> None:
        context = self.server.sim._tls_context
        if context is not None:
            self.request = context.wrap_socket(self.request, server_side=True)
        super().setup()

    def _serve(self, method: str) -> None:
        parts = urlsplit(self.path)
        query = {k: v[-1] for k, v in parse_qs(parts.query).items()}
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        self.server.sim._dispatch(self, method, parts.path, query, raw)

    def do_GET(self) -> None:  # noqa: N802
        self._serve("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._serve("POST")

    def do_PUT(self) -> None:  # noqa: N802
        self._serve("PUT")

    def do_PATCH(self) -> None:  # noqa: N802
        self._serve("PATCH")

    def do_DELETE(self) -> None:  # noqa: N802
        self._serve("DELETE")


class RestSim:
    """The invented REST service. See the module documentation."""

    def __init__(
        self,
        auth: dict[str, Any] | None = None,
        pages: dict[str, Any] | None = None,
        resources: dict[str, Any] | None = None,
        tls: tuple[str, str] | None = None,
    ) -> None:
        self._auth = dict(auth) if auth else None
        self._pages = dict(pages) if pages else None
        self._resources: dict[str, Any] = copy.deepcopy(resources or {})
        self._tls = tls
        self._tls_context: ssl.SSLContext | None = None
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._log: list[dict[str, Any]] = []
        self._faults: list[dict[str, Any]] = []
        self._handlers: dict[tuple[str, str], Callable[[dict[str, Any]], Any]] = {}
        self._endless: dict[str, int | None] = {}
        self._sse: dict[str, list[tuple[str, str]]] = {}
        self._tokens: list[str] = []
        self._valid_tokens: set[str] = set()
        self._revision = 1
        self._stopped = False
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None
        self.port = 0
        self.endless_bytes = 0

    # ------------------------------------------------------------------ lifecycle

    @property
    def base_url(self) -> str:
        """`http(s)://127.0.0.1:<port>`."""
        return f"{'https' if self._tls else 'http'}://127.0.0.1:{self.port}"

    @property
    def revision(self) -> int:
        """The current revision (grows with every change of a resource)."""
        with self._lock:
            return self._revision

    def start(self) -> "RestSim":
        if self._tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(self._tls[0], self._tls[1])
            self._tls_context = context
        self._server = _Server(("127.0.0.1", 0), _Handler)
        self._server.sim = self
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(GUARD_SECONDS)
            self._thread = None

    # ------------------------------------------------------------------ programming the service

    def fail_next(
        self, method: str, path: str, status: int, count: int = 1, headers: dict[str, str] | None = None,
        after: int = 0,
    ) -> None:
        """The next `count` requests `method path` are answered with `status` and an error body.

        `after` lets that many matching requests through first.
        """
        self._add_fault({"kind": "status", "method": method, "path": path, "count": count,
                         "status": status, "headers": dict(headers or {}), "after": after})

    def drop_next(self, method: str, path: str, count: int = 1) -> None:
        """The next `count` requests `method path` get no answer: the connection is cut."""
        self._add_fault({"kind": "drop", "method": method, "path": path, "count": count, "after": 0})

    def redirect_next(self, method: str, path: str, location: str, count: int = 1, status: int = 302) -> None:
        """The next `count` requests `method path` are answered with a redirect to `location`."""
        self._add_fault({"kind": "redirect", "method": method, "path": path, "count": count,
                         "status": status, "location": location, "after": 0})

    def _add_fault(self, fault: dict[str, Any]) -> None:
        with self._lock:
            self._faults.append(fault)

    def clear_faults(self) -> None:
        """Forget the failures that were announced and not used."""
        with self._lock:
            self._faults.clear()

    def set_resource(self, path: str, value: Any) -> None:
        with self._lock:
            self._resources[path] = copy.deepcopy(value)
            self._revision += 1

    def get_resource(self, path: str) -> Any:
        with self._lock:
            return copy.deepcopy(self._resources.get(path))

    def set_handler(self, method: str, path: str, function: Callable[[dict[str, Any]], Any]) -> None:
        """Serve `method path` with `function(request) -> (status, json_value)`.

        `request` has `method`, `path`, `query`, `body` (bytes) and `json` (parsed body or None).
        """
        with self._lock:
            self._handlers[(method, path)] = function

    def serve_endless(self, path: str, declared_length: int | None = None) -> None:
        """`GET path` streams JSON-looking bytes without end (chunked), or declares `declared_length`."""
        with self._lock:
            self._endless[path] = declared_length

    def serve_sse(self, path: str) -> None:
        """`GET path` is a server-sent event stream; every client first receives the events pushed so far."""
        with self._cond:
            self._sse.setdefault(path, [])

    def push_event(self, path: str, data: str, event: str = "") -> None:
        """Append one event (`data` is sent as it is, one `data:` line) to the stream at `path`."""
        with self._cond:
            self._sse[path].append((event, data))
            self._cond.notify_all()

    def revoke_tokens(self) -> None:
        """Every OAuth 2 token issued so far stops being accepted."""
        with self._lock:
            self._valid_tokens.clear()

    def issued_tokens(self) -> list[str]:
        """Every OAuth 2 access token issued so far (for leak checks in tests)."""
        with self._lock:
            return list(self._tokens)

    # ------------------------------------------------------------------ observing

    def log(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._log)

    def clear_log(self) -> None:
        with self._lock:
            self._log.clear()

    def count(self, method: str, path: str) -> int:
        """Number of logged requests `method path`."""
        with self._lock:
            return sum(1 for e in self._log if e["method"] == method and e["path"] == path)

    def wait_for_request(self, method: str, path: str, count: int = 1, guard: float = GUARD_SECONDS) -> None:
        """Block until `count` requests `method path` are logged (large guard, no timing assertion)."""
        with self._cond:
            ok = self._cond.wait_for(
                lambda: sum(1 for e in self._log if e["method"] == method and e["path"] == path) >= count, guard
            )
        assert ok, f"no {count} request(s) {method} {path} within the guard"

    # ------------------------------------------------------------------ serving

    def _record(self, method: str, path: str, query: dict[str, str], status: int, auth: str) -> None:
        with self._cond:
            self._log.append({"seq": len(self._log) + 1, "method": method, "path": path,
                              "query": dict(query), "status": status, "auth": auth})
            self._cond.notify_all()

    def _send(self, h: _Handler, status: int, body: Any = None, headers: dict[str, str] | None = None) -> None:
        raw = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode("utf-8"))
        h.send_response(status)
        if status not in (204, 304):
            h.send_header("Content-Type", "application/json")
            h.send_header("Content-Length", str(len(raw)))
        h.send_header("ETag", f'"v{self.revision}"')
        h.send_header("X-Config-Version", f"rev-{self.revision}")
        for name, value in (headers or {}).items():
            h.send_header(name, value)
        h.end_headers()
        if raw and status not in (204, 304):
            h.wfile.write(raw)

    def _take_fault(self, method: str, path: str) -> dict[str, Any] | None:
        with self._lock:
            for fault in self._faults:
                if fault["method"] == method and fault["path"] == path and fault["count"] > 0:
                    if fault["after"] > 0:
                        fault["after"] -= 1
                        continue
                    fault["count"] -= 1
                    return dict(fault)
        return None

    def _check_auth(self, h: _Handler) -> str:
        """Return `none`, `basic`, `bearer`, `bad` or `missing` (the scheme the request used and whether it fits)."""
        if self._auth is None:
            return "none"
        header = h.headers.get("Authorization", "")
        if not header:
            return "missing"
        scheme = self._auth["scheme"]
        if scheme == "basic" and header.startswith("Basic "):
            expected = base64.b64encode(f"{self._auth['username']}:{self._auth['password']}".encode()).decode()
            return "basic" if secrets.compare_digest(header[6:], expected) else "bad"
        if scheme == "bearer" and header.startswith("Bearer "):
            return "bearer" if secrets.compare_digest(header[7:], self._auth["token"]) else "bad"
        if scheme == "oauth2" and header.startswith("Bearer "):
            with self._lock:
                return "bearer" if header[7:] in self._valid_tokens else "bad"
        return "bad"

    def _token_endpoint(self, h: _Handler, raw: bytes) -> int:
        form = {k: v[-1] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
        client_id, client_secret = form.get("client_id", ""), form.get("client_secret", "")
        header = h.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                client_id, _, client_secret = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                client_id, client_secret = unquote(client_id), unquote(client_secret)
            except (ValueError, UnicodeDecodeError):
                pass
        ok = (
            form.get("grant_type") == "client_credentials"
            and secrets.compare_digest(client_id, self._auth["client_id"])
            and secrets.compare_digest(client_secret, self._auth["client_secret"])
        )
        if not ok:
            self._send(h, 401, {"error": "invalid_client"})
            return 401
        token = secrets.token_urlsafe(24)
        with self._lock:
            self._tokens.append(token)
            self._valid_tokens.add(token)
        self._send(h, 200, {"access_token": token, "token_type": "Bearer",
                            "expires_in": int(self._auth.get("expires_in", 3600))})
        return 200

    def _dispatch(self, h: _Handler, method: str, path: str, query: dict[str, str], raw: bytes) -> None:
        fault = self._take_fault(method, path)
        if fault is not None:
            if fault["kind"] == "drop":
                self._record(method, path, query, 0, "none")
                h.close_connection = True
                try:
                    h.request.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
            if fault["kind"] == "redirect":
                self._send(h, fault["status"], {"moved": True}, {"Location": fault["location"]})
                self._record(method, path, query, fault["status"], "none")
                return
            self._send(h, fault["status"], {"error": "injected"}, fault["headers"])
            self._record(method, path, query, fault["status"], "none")
            return
        if self._auth is not None and self._auth["scheme"] == "oauth2" and method == "POST" \
                and path == self._auth.get("token_path", "/oauth/token"):
            status = self._token_endpoint(h, raw)
            self._record(method, path, query, status, "client")
            return
        auth = self._check_auth(h)
        if auth in ("bad", "missing"):
            self._send(h, 401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            self._record(method, path, query, 401, auth)
            return
        status = self._route(h, method, path, query, raw, auth)
        if status is not None:
            self._record(method, path, query, status, auth)

    def _route(self, h: _Handler, method: str, path: str, query: dict[str, str], raw: bytes, auth: str) -> int | None:
        with self._lock:
            custom = self._handlers.get((method, path))
            endless = path in self._endless and method == "GET"
            stream = path in self._sse and method == "GET"
        if custom is not None:
            try:
                parsed = json.loads(raw) if raw else None
            except ValueError:
                parsed = None
            result = custom({"method": method, "path": path, "query": query, "body": raw, "json": parsed})
            status, body = result[0], result[1]
            self._send(h, status, body, result[2] if len(result) > 2 else None)
            return status
        if endless:
            self._record(method, path, query, 200, auth)
            self._stream_endless(h, self._endless[path])
            return None
        if stream:
            self._record(method, path, query, 200, auth)
            self._stream_events(h, path)
            return None
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            self._send(h, 400, {"error": "bad json"})
            return 400
        status, payload, headers = self._resource(method, path, query, body)
        self._send(h, status, payload, headers)
        return status

    # ------------------------------------------------------------------ resources

    def _resource(self, method: str, path: str, query: dict[str, str], body: Any) -> tuple[int, Any, dict[str, str]]:
        with self._lock:
            if path in self._resources:
                value = self._resources[path]
                if isinstance(value, list):
                    return self._collection(method, path, query, value, body)
                if method == "GET":
                    return 200, copy.deepcopy(value), {}
                if method in ("PUT", "PATCH") and isinstance(body, dict) and isinstance(value, dict):
                    self._resources[path] = body if method == "PUT" else {**value, **body}
                    self._revision += 1
                    return 200, copy.deepcopy(self._resources[path]), {}
                return 405, {"error": "method not allowed"}, {}
            head, _, tail = path.rpartition("/")
            if isinstance(self._resources.get(head), list):
                return self._member(method, self._resources[head], unquote(tail), body)
            return 404, {"error": "not found"}, {}

    def _collection(self, method: str, path: str, query: dict[str, str], items: list[Any], body: Any) -> tuple[int, Any, dict[str, str]]:
        if method == "GET":
            return self._page(path, query, items)
        if method == "POST" and isinstance(body, dict) and "id" in body:
            if any(str(i.get("id")) == str(body["id"]) for i in items):
                return 409, {"error": "exists"}, {}
            items.append(copy.deepcopy(body))
            self._revision += 1
            return 201, copy.deepcopy(body), {}
        return (400 if method == "POST" else 405), {"error": "refused"}, {}

    def _member(self, method: str, items: list[Any], ident: str, body: Any) -> tuple[int, Any, dict[str, str]]:
        index = next((n for n, i in enumerate(items) if str(i.get("id")) == ident), None)
        if index is None:
            return 404, {"error": "not found"}, {}
        if method == "GET":
            return 200, copy.deepcopy(items[index]), {}
        if method == "DELETE":
            del items[index]
            self._revision += 1
            return 204, None, {}
        if method in ("PUT", "PATCH") and isinstance(body, dict):
            merged = dict(body) if method == "PUT" else {**items[index], **body}
            merged["id"] = items[index]["id"]
            items[index] = merged
            self._revision += 1
            return 200, copy.deepcopy(merged), {}
        return 405, {"error": "method not allowed"}, {}

    def _page(self, path: str, query: dict[str, str], items: list[Any]) -> tuple[int, Any, dict[str, str]]:
        pages = self._pages
        if not pages:
            return 200, {"items": copy.deepcopy(items)}, {}
        size = int(pages.get("size", 2))
        style = pages.get("style")
        try:
            if style == "link_header":
                page = max(1, int(query.get("page", 1)))
                chunk = items[(page - 1) * size: page * size]
                last = max(1, -(-len(items) // size))
                links = []
                if page > 1:
                    links.append(f'<{self.base_url}{quote(path)}?page={page - 1}>; rel="prev"')
                if page < last:
                    links.append(f'<{self.base_url}{quote(path)}?page={page + 1}>; rel="next"')
                    links.append(f'<{self.base_url}{quote(path)}?page={last}>; rel="last"')
                return 200, {"items": copy.deepcopy(chunk)}, ({"Link": ", ".join(links)} if links else {})
            if style == "cursor":
                limit = max(1, int(query.get("limit", size)))
                start = int(query["cursor"][4:]) if query.get("cursor") else 0
                nxt = f"cur-{start + limit}" if start + limit < len(items) else None
                return 200, {"items": copy.deepcopy(items[start: start + limit]), "next": nxt}, {}
            if style == "offset":
                limit = max(1, int(query.get("limit", size)))
                start = max(0, int(query.get("offset", 0)))
                return 200, {"items": copy.deepcopy(items[start: start + limit]), "total": len(items)}, {}
        except (ValueError, KeyError):
            return 400, {"error": "bad paging parameter"}, {}
        return 200, {"items": copy.deepcopy(items)}, {}

    # ------------------------------------------------------------------ streams

    def _stream_endless(self, h: _Handler, declared: int | None) -> None:
        h.close_connection = True
        h.send_response(200)
        h.send_header("Content-Type", "application/json")
        h.send_header("Connection", "close")
        if declared is None:
            h.send_header("Transfer-Encoding", "chunked")
        else:
            h.send_header("Content-Length", str(declared))
        h.end_headers()
        try:
            if declared is not None:
                h.wfile.write(b'{"items": [')
                h.connection.settimeout(GUARD_SECONDS)
                while h.connection.recv(1):  # wait for the client to give up
                    pass
                return
            head = b'{"items": ['
            h.wfile.write(f"{len(head):x}\r\n".encode() + head + b"\r\n")
            sent = len(head)
            while sent < ENDLESS_CAP:
                h.wfile.write(f"{len(_CHUNK):x}\r\n".encode() + _CHUNK + b"\r\n")
                sent += len(_CHUNK)
                with self._lock:
                    self.endless_bytes += len(_CHUNK)
            h.wfile.write(b"0\r\n\r\n")
        except (OSError, ValueError):
            return

    def _stream_events(self, h: _Handler, path: str) -> None:
        h.close_connection = True
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Cache-Control", "no-cache")
        h.send_header("Connection", "close")
        h.end_headers()
        sent = 0
        try:
            h.wfile.write(b": open\n\n")
            while True:
                with self._cond:
                    self._cond.wait_for(lambda: self._stopped or len(self._sse[path]) > sent, 1.0)
                    if self._stopped:
                        return
                    batch = self._sse[path][sent:]
                if not batch:
                    h.wfile.write(b": ping\n\n")
                    continue
                for event, data in batch:
                    text = (f"event: {event}\n" if event else "") + f"data: {data}\n\n"
                    h.wfile.write(text.encode("utf-8"))
                sent += len(batch)
        except (OSError, ValueError):
            return
