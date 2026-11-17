"""Authentication schemes: none, basic, bearer, OAuth 2 client credentials (WP1123)."""

from __future__ import annotations

from nos_adapter import Credentials


class Authenticator:
    """Produces request headers for one device; secrets never leave this object."""

    def __init__(self, scheme: str, credentials: Credentials, settings: dict) -> None:
        self.scheme = scheme
        self._credentials = credentials
        self._settings = settings

    async def headers(self) -> dict[str, str]:
        """Return the authorization headers, fetching or refreshing a token when needed."""
        raise NotImplementedError("WP1123")

    def __repr__(self) -> str:
        return f"Authenticator(scheme={self.scheme!r})"
