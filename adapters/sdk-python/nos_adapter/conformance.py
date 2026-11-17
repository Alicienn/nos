"""Conformance kit: checks that any adapter author can run against their own adapter."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from nos_adapter.adapter import Adapter


@dataclass
class Scenario:
    """What the kit needs to exercise an adapter.

    `device`, `address`, `port`, `settings` and `username` go to `connect`; `secrets` are values
    that must never appear in any output; `changes` is a list of `(path, ChangeOp, value_json)`
    that the adapter must accept and that must alter the configuration.
    """

    device: str = "dev1"
    address: str = "127.0.0.1"
    port: int = 0
    settings: dict[str, Any] = field(default_factory=dict)
    username: str = "tester"
    secrets: dict[str, bytes] = field(default_factory=dict)
    changes: list[tuple[str, int, str]] = field(default_factory=list)


def run(factory: Callable[[], Adapter], scenario: Scenario) -> list[str]:
    """Run all checks against a fresh adapter from `factory`; return the list of failures.

    An empty list means the adapter is conformant. Realised by WP1113.
    """
    raise NotImplementedError("WP1113")
