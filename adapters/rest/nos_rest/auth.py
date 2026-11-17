"""Authentication schemes: none, basic, bearer, OAuth 2 client credentials (WP1123)."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Any
from urllib.parse import urlencode, urlsplit

from nos_adapter import Credentials
from nos_adapter.errors import AuthFailed, ValidationFailed
from nos_rest.client import RestClient, fault_for_status

SCHEMES = ("none", "basic", "bearer", "oauth2_client_credentials")
MAX_TOKEN_CHARS = 8192
DEFAULT_LIFETIME_S = 300.0
MAX_TOKEN_RESPONSE_BYTES = 64 * 1024


def _visible_ascii(text: str) -> bool:
    return bool(text) and all(0x21 <= ord(c) <= 0x7E for c in text)


def check_token_url(token_url: Any, allow_insecure_http: bool = False) -> str:
    """Return the checked token endpoint URL (https unless `allow_insecure_http`)."""
    if not isinstance(token_url, str) or not 0 < len(token_url) <= 2048:
        raise ValidationFailed("setting token_url must be a URL of at most 2048 characters")
    if any(not 0x21 <= ord(c) <= 0x7E or c == "\\" for c in token_url):
        raise ValidationFailed("setting token_url must be ASCII without space, control character or backslash")
    try:
        parts = urlsplit(token_url)
        parts.port  # noqa: B018 (raises ValueError for a bad port)
    except ValueError:
        raise ValidationFailed("setting token_url is not a valid URL") from None
    allowed = ("https", "http") if allow_insecure_http else ("https",)
    if parts.scheme not in allowed:
        raise ValidationFailed("setting token_url must use https")
    if not parts.hostname or "@" in parts.netloc or parts.fragment:
        raise ValidationFailed("setting token_url needs a host, no credentials and no fragment")
    return token_url


class Authenticator:
    """Produces request headers for one device; secrets never leave this object."""

    def __init__(self, scheme: str, credentials: Credentials, settings: dict) -> None:
        if scheme not in SCHEMES:
            raise ValidationFailed("auth must be one of: " + ", ".join(SCHEMES))
        self.scheme = scheme
        self._credentials = credentials
        self._settings = settings
        self._static: dict[str, str] = {}
        self._client: RestClient | None = None
        self._token_url = ""
        self._token = ""
        self._expires_at = 0.0
        self._lock = asyncio.Lock()
        if scheme == "basic":
            self._static = {"Authorization": self._basic_value()}
        elif scheme == "bearer":
            token = self._secret("token")
            if not _visible_ascii(token) or len(token) > MAX_TOKEN_CHARS:
                raise ValidationFailed("credentials: secret token must be visible ASCII text")
            self._static = {"Authorization": "Bearer " + token}
        elif scheme == "oauth2_client_credentials":
            self._token_url = check_token_url(settings.get("token_url"), bool(settings.get("allow_insecure_http")))
            self._secret("client_id")
            self._secret("client_secret")

    # ------------------------------------------------------------------ credentials

    def _secret(self, name: str) -> str:
        try:
            value = self._credentials.secret_text(name)
        except UnicodeDecodeError:
            value = None
        if value is None or value == "":
            raise ValidationFailed(f"credentials: secret {name} is required for auth {self.scheme}")
        return value

    def _basic_value(self) -> str:
        user = self._credentials.username
        password = self._secret("password")
        if not user or ":" in user or any(ord(c) < 0x20 or ord(c) == 0x7F for c in user + password):
            raise ValidationFailed("credentials: a basic user name needs text without ':' or control characters")
        return "Basic " + base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")

    # ------------------------------------------------------------------ OAuth 2

    @property
    def can_renew(self) -> bool:
        """True when a new token can be requested after a 401."""
        return self.scheme == "oauth2_client_credentials"

    def invalidate(self) -> None:
        """Forget the cached token so that the next call fetches a new one."""
        self._token = ""
        self._expires_at = 0.0

    def _token_client(self) -> RestClient:
        if self._client is None:
            parts = urlsplit(self._token_url)
            origin = f"{parts.scheme}://{parts.netloc}"
            timeout = self._settings.get("timeout_s", 10.0)
            self._client = RestClient(origin, True, float(timeout), ca_file=self._settings.get("ca_file") or None)
        return self._client

    async def _fetch_token(self) -> None:
        body = urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self._secret("client_id"),
                "client_secret": self._secret("client_secret"),
            }
        ).encode("ascii")
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        response = await self._token_client().request("POST", self._token_url, headers, body)
        if response.status in (400, 401, 403):
            raise AuthFailed("the token endpoint refused the client credentials")
        problem = fault_for_status(response.status, (200,))
        if problem is not None:
            raise problem
        if len(response.body) > MAX_TOKEN_RESPONSE_BYTES:
            raise ValidationFailed("the token response is too large")
        try:
            document = json.loads(response.body)
        except (ValueError, RecursionError):
            raise ValidationFailed("the token response is not valid JSON") from None
        if not isinstance(document, dict):
            raise ValidationFailed("the token response is not a JSON object")
        token = document.get("access_token")
        if not isinstance(token, str) or not _visible_ascii(token) or len(token) > MAX_TOKEN_CHARS:
            raise ValidationFailed("the token response holds no usable access_token")
        kind = document.get("token_type", "Bearer")
        if not isinstance(kind, str) or kind.lower() != "bearer":
            raise ValidationFailed("the token response holds a token type other than Bearer")
        lifetime = document.get("expires_in", DEFAULT_LIFETIME_S)
        if isinstance(lifetime, bool) or not isinstance(lifetime, (int, float)) or not 0 <= lifetime < 10**9:
            lifetime = DEFAULT_LIFETIME_S
        self._token = token
        self._expires_at = time.monotonic() + lifetime - min(30.0, 0.1 * lifetime)

    async def headers(self) -> dict[str, str]:
        """Return the authorization headers, fetching or refreshing a token when needed."""
        if self.scheme == "none":
            return {}
        if self.scheme != "oauth2_client_credentials":
            return dict(self._static)
        async with self._lock:
            if not self._token or time.monotonic() >= self._expires_at:
                await self._fetch_token()
            return {"Authorization": "Bearer " + self._token}

    async def close(self) -> None:
        """Forget the token and release the token client."""
        self.invalidate()
        if self._client is not None:
            await self._client.close()
            self._client = None

    def __repr__(self) -> str:
        return f"Authenticator(scheme={self.scheme!r})"
