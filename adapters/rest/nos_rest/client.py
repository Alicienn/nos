"""HTTP client over the standard library (`http.client`, `ssl`): TLS verified, no redirects (WP1123).

One client serves one origin (the `base_url` of a device). It never follows a redirect, never sends a request to
another origin, reads a response body only up to a fixed limit, and keeps every URL, header and body out of its
error messages. The blocking calls run in worker threads so that the adapter stays asynchronous.
"""

from __future__ import annotations

import asyncio
import http.client
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from nos_adapter.errors import (
    AdapterFault,
    AuthFailed,
    Conflict,
    RejectedByDevice,
    Timeout,
    Unreachable,
    ValidationFailed,
)
from nos_rest.mapping import MAX_RESPONSE_BYTES

USER_AGENT = "nos-rest-adapter/0.1"
MAX_LINE_BYTES = 1024 * 1024
_CHUNK = 64 * 1024
_STREAM_IDLE_S = 300.0
_DEFAULT_PORTS = {"http": 80, "https": 443}


@dataclass
class HttpResponse:
    """Status, headers and body of one response."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    def header(self, name: str) -> str | None:
        """Return the header `name` (case does not matter) or None."""
        return get_header(self.headers, name)


def get_header(headers: dict[str, str], name: str) -> str | None:
    """Look a header up without regard to case."""
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return value
    return None


def origin_of(url: str) -> tuple[str, str, int]:
    """Return `(scheme, host, port)` of an absolute http(s) URL; `ValidationFailed` otherwise."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValidationFailed("the URL is not valid") from None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        raise ValidationFailed("the URL must be an absolute http or https URL")
    return scheme, parts.hostname.lower(), port or _DEFAULT_PORTS[scheme]


def fault_for_status(status: int, success_codes: list[int] | tuple[int, ...]) -> AdapterFault | None:
    """Map an HTTP status to a fault (None when the status is a success of the request)."""
    if status in success_codes:
        return None
    if status == 401:
        return AuthFailed("the device refused the credentials")
    if status == 408:
        return Timeout("the device did not answer in time")
    if status == 409:
        return Conflict("the device reports a conflict (status 409)")
    if status == 429 or status >= 500:
        return Unreachable(f"the device cannot serve the request now (status {status})")
    if 300 <= status < 400:
        return RejectedByDevice(f"the device answered with a redirect (status {status}), which is never followed")
    if 400 <= status < 500:
        return RejectedByDevice(f"the device rejected the request (status {status})")
    return RejectedByDevice(f"the device answered with an unexpected status ({status})")


def _transport_fault(exc: BaseException) -> AdapterFault:
    """Turn a network or protocol error into a fault whose text holds no address, URL or header."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return Unreachable("the TLS certificate of the device could not be verified")
    if isinstance(exc, TimeoutError):
        return Timeout("the device did not answer in time")
    if isinstance(exc, ssl.SSLError):
        return Unreachable("the TLS handshake with the device failed")
    if isinstance(exc, (ValueError, UnicodeError)):
        return ValidationFailed("the request holds a value that cannot be sent")
    if isinstance(exc, socket.gaierror):
        return Unreachable("the name of the device cannot be resolved")
    return Unreachable(f"cannot talk to the device ({type(exc).__name__})")


class LineStream:
    """An open response read line by line (server-sent events). Close it to unblock a pending read."""

    def __init__(self, conn: http.client.HTTPConnection, response: http.client.HTTPResponse, sock: socket.socket | None):
        self._conn = conn
        self._response = response
        self._sock = sock
        self._closed = False

    async def readline(self) -> bytes | None:
        """Return the next line (with its end of line), or None at the end of the stream."""
        if self._closed:
            return None
        try:
            line = await asyncio.to_thread(self._response.readline, MAX_LINE_BYTES + 1)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            if self._closed:
                return None
            raise _transport_fault(exc) from None
        if len(line) > MAX_LINE_BYTES:
            raise ValidationFailed("a line of the event stream is too long")
        return line or None

    def close(self) -> None:
        """Close the stream; a read blocked in a thread returns at once."""
        if self._closed:
            return
        self._closed = True
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        for item in (self._response, self._conn):
            try:
                item.close()
            except (OSError, ValueError):
                pass


class RestClient:
    """One client per device: HTTPS (or HTTP when allowed upstream), one origin, no redirect."""

    def __init__(
        self,
        base_url: str,
        verify_tls: bool = True,
        timeout_s: float = 10.0,
        *,
        ca_file: str | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        if verify_tls is not True:
            raise ValidationFailed("TLS verification cannot be disabled")
        self.base_url = base_url
        self.verify_tls = True
        self.timeout_s = float(timeout_s)
        self.max_response_bytes = max_response_bytes
        self._origin = origin_of(base_url)
        try:
            self._context = ssl.create_default_context(cafile=ca_file) if self._origin[0] == "https" or ca_file else None
        except (OSError, ssl.SSLError, ValueError):
            raise ValidationFailed("setting ca_file: the file cannot be read as a PEM certificate file") from None

    def __repr__(self) -> str:
        return f"RestClient(scheme={self._origin[0]!r})"

    # ------------------------------------------------------------------ one request

    def _connection(self, url: str) -> tuple[http.client.HTTPConnection, str]:
        if origin_of(url) != self._origin:
            raise ValidationFailed("the request targets another origin than the device")
        parts = urlsplit(url)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        scheme, host, port = self._origin
        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=self.timeout_s, context=self._context
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=self.timeout_s)
        return conn, target

    @staticmethod
    def _headers(headers: dict[str, str] | None, accept: str) -> dict[str, str]:
        merged = {"Accept": accept, "User-Agent": USER_AGENT, "Connection": "close"}
        lowered = {k.lower() for k in merged}
        for name, value in (headers or {}).items():
            if name.lower() in lowered:
                merged = {k: v for k, v in merged.items() if k.lower() != name.lower()}
            merged[name] = value
        return merged

    def _request_sync(self, method: str, url: str, headers: dict[str, str] | None, body: bytes) -> HttpResponse:
        conn, target = self._connection(url)
        try:
            conn.request(method, target, body=body or None, headers=self._headers(headers, "application/json"))
            response = conn.getresponse()
            status = response.status
            received = {}
            for name, value in response.getheaders():
                received[name] = f"{received[name]}, {value}" if name in received else value
            data = b""
            if status not in (204, 304) and not 300 <= status < 400 and method != "HEAD":
                data = self._read_body(response)
            return HttpResponse(status, received, data)
        except AdapterFault:
            raise
        except (OSError, http.client.HTTPException, ValueError, UnicodeError) as exc:
            raise _transport_fault(exc) from None
        finally:
            conn.close()

    def _read_body(self, response: http.client.HTTPResponse) -> bytes:
        limit = self.max_response_bytes
        declared = response.getheader("Content-Length")
        if declared is not None and declared.strip().isdigit() and int(declared) > limit:
            raise ValidationFailed(f"the response is larger than {limit} bytes")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = response.read(_CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValidationFailed(f"the response is larger than {limit} bytes")
            chunks.append(chunk)
        return b"".join(chunks)

    async def request(
        self, method: str, url: str, headers: dict[str, str] | None = None, body: bytes = b""
    ) -> HttpResponse:
        """Send one request; map transport failures to `Unreachable` and `Timeout`."""
        return await asyncio.to_thread(self._request_sync, method, url, headers, body)

    # ------------------------------------------------------------------ streams

    def _open_stream_sync(self, url: str, headers: dict[str, str] | None) -> LineStream:
        conn, target = self._connection(url)
        try:
            conn.connect()
            sock = conn.sock
            conn.request("GET", target, headers=self._headers(headers, "text/event-stream"))
            response = conn.getresponse()
            problem = fault_for_status(response.status, (200,))
            if problem is not None:
                raise problem
            if sock is not None:
                sock.settimeout(_STREAM_IDLE_S)
            return LineStream(conn, response, sock)
        except AdapterFault:
            conn.close()
            raise
        except (OSError, http.client.HTTPException, ValueError, UnicodeError) as exc:
            conn.close()
            raise _transport_fault(exc) from None

    async def open_stream(self, url: str, headers: dict[str, str] | None = None) -> LineStream:
        """Open `url` with GET and return the stream of its lines (status 200 only)."""
        return await asyncio.to_thread(self._open_stream_sync, url, headers)

    async def close(self) -> None:
        """Release connections (none are kept between requests)."""
        return None
