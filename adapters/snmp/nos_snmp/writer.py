"""Plan, apply and undo SNMP SET operations from changes (WP1117)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from nos_adapter import Change, NativeStep
from nos_snmp.mapping import MapFile
from nos_snmp.snmp_client import SnmpSession


@dataclass
class SetPlan:
    """Varbinds to write and the previous values to restore."""

    varbinds: list[tuple[str, str, Any]] = field(default_factory=list)
    previous: list[tuple[str, str, Any]] = field(default_factory=list)
    steps: list[NativeStep] = field(default_factory=list)


async def plan_changes(
    session: SnmpSession, mapping: MapFile, changes: list[Change], row_creation: str
) -> SetPlan:
    """Validate the changes, read previous values and build the plan; no SET is sent."""
    raise NotImplementedError("WP1117")


async def apply_plan(session: SnmpSession, plan: SetPlan) -> int:
    """Send the SETs; return the number of varbinds written."""
    raise NotImplementedError("WP1117")


async def undo_plan(session: SnmpSession, plan: SetPlan) -> None:
    """Write the previous values back (rollback `INVERSE_COMMANDS`)."""
    raise NotImplementedError("WP1117")
