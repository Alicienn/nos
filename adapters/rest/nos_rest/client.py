"""HTTP client over `httpx` (imported inside functions only); TLS verified, no redirects (WP1123)."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class HttpResponse:
    """Status, headers and body of one response."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


class RestClient:
    """One client per device."""

    def __init__(self, base_url: str, verify_tls: bool = True, timeout_s: float = 10.0) -> None:
        self.base_url = base_url
        self.verify_tls = verify_tls
        self.timeout_s = timeout_s

    async def request(
        self, method: str, url: str, headers: dict[str, str] | None = None, body: bytes = b""
    ) -> HttpResponse:
        """Send one request; map transport failures to `Unreachable` and `Timeout`."""
        raise NotImplementedError("WP1123")

    async def close(self) -> None:
        """Release connections."""
        raise NotImplementedError("WP1123")
