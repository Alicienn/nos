"""Plain data types of the adapter SDK, mirroring the messages of `nos.adapter.v1`."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class RollbackStrategy(enum.IntEnum):
    """How a committed change is undone."""

    NONE = 0
    NATIVE = 1
    INVERSE_COMMANDS = 2
    SNAPSHOT_RESTORE = 3


class FingerprintKind(enum.IntEnum):
    """Kind of configuration fingerprint."""

    NONE = 0
    HASH_OF_CONFIG = 1
    DEVICE_SIGNATURE = 2


class ChangeOp(enum.IntEnum):
    """Operation of one change."""

    UNSPECIFIED = 0
    CREATE = 1
    MERGE = 2
    REPLACE = 3
    DELETE = 4
    REMOVE = 5


class FaultCode(enum.IntEnum):
    """Fault codes of the protocol."""

    UNSPECIFIED = 0
    UNREACHABLE = 1
    AUTH_FAILED = 2
    TIMEOUT = 3
    REJECTED_BY_DEVICE = 4
    VALIDATION = 5
    CONFLICT = 6
    NOT_SUPPORTED = 7
    NOT_CONNECTED = 8
    INTERNAL = 9


class FaultEffect(enum.IntEnum):
    """What a failed operation did to the device."""

    UNCHANGED = 0
    MODIFIED = 1
    UNCERTAIN = 2


class NotificationKind(enum.IntEnum):
    """Kind of asynchronous notification."""

    UNSPECIFIED = 0
    EVENT = 1
    ALARM = 2
    CONFIG_CHANGE = 3
    STATE = 4


class NotificationSeverity(enum.IntEnum):
    """Severity of a notification."""

    INDETERMINATE = 0
    WARNING = 1
    MINOR = 2
    MAJOR = 3
    CRITICAL = 4
    CLEARED = 5


@dataclass
class Capabilities:
    """What the adapter guarantees; returned by `describe`."""

    adapter_name: str
    adapter_version: str
    protocol_version: int = 1
    atomic_commit: bool = False
    rollback: RollbackStrategy = RollbackStrategy.NONE
    fingerprint: FingerprintKind = FingerprintKind.NONE
    fingerprint_cheap: bool = False
    notifications: bool = False
    state_data: bool = False
    actions: bool = False
    needs_full_config: bool = False
    max_changes_per_prepare: int = 10000
    native_plan_language: str = ""
    settings_schema_json: str = ""


@dataclass
class Change:
    """One change of a transaction (RFC 7951 instance identifier and JSON value)."""

    path: str
    op: ChangeOp
    value_json: str = ""
    order: int = 0


@dataclass
class NativeStep:
    """One step of the plan in the device's native language."""

    text: str
    sensitive: bool = False


@dataclass
class Plan:
    """Result of `prepare`."""

    token: str = ""
    steps: list[NativeStep] = field(default_factory=list)
    nothing_to_do: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class CommitResult:
    """Result of `commit`."""

    revert_token: str = ""
    steps_applied: int = 0


@dataclass
class FingerprintValue:
    """Result of `fingerprint`."""

    kind: FingerprintKind = FingerprintKind.NONE
    value: str = ""
    taken_at_ms: int = 0


@dataclass
class Notification:
    """One asynchronous event, alarm, configuration change or state change."""

    device: str
    sequence: int
    time_ms: int
    kind: NotificationKind = NotificationKind.EVENT
    severity: NotificationSeverity = NotificationSeverity.INDETERMINATE
    payload_json: str = ""
    native_text: str = ""


@dataclass
class Fault:
    """Wire form of a fault, as seen by a client of the adapter."""

    code: FaultCode
    message: str = ""
    effect: FaultEffect = FaultEffect.UNCHANGED
    retryable: bool = False
