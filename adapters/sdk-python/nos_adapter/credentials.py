"""Device credentials received in `connect`; secret values never appear in `repr` or `str`."""

from __future__ import annotations

MASK = "***"


class Credentials:
    """A user name and named secrets (`password`, `community`, `auth_key`, ...)."""

    __slots__ = ("username", "_secrets")

    def __init__(self, username: str = "", secrets: dict[str, bytes] | None = None) -> None:
        self.username = username
        self._secrets: dict[str, bytes] = dict(secrets or {})

    def secret(self, name: str) -> bytes | None:
        """Return the secret `name` as bytes, or None when absent."""
        return self._secrets.get(name)

    def secret_text(self, name: str) -> str | None:
        """Return the secret `name` decoded as UTF-8, or None when absent."""
        value = self._secrets.get(name)
        return None if value is None else value.decode("utf-8")

    def names(self) -> list[str]:
        """Return the sorted names of the secrets held."""
        return sorted(self._secrets)

    def secret_values(self) -> list[bytes]:
        """Return all secret values (for log masking)."""
        return [v for v in self._secrets.values() if v]

    def __repr__(self) -> str:
        masked = ", ".join(f"{k}={MASK}" for k in sorted(self._secrets))
        return f"Credentials(username={self.username!r}, secrets=[{masked}])"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, Credentials)
            and self.username == other.username
            and self._secrets == other._secrets
        )

    __hash__ = None  # type: ignore[assignment]
