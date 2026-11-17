"""SDK for writing NOS southbound adapters (protocol `nos.adapter.v1`)."""

from nos_adapter.adapter import Adapter
from nos_adapter.credentials import Credentials
from nos_adapter.errors import (
    AdapterFault,
    AuthFailed,
    Conflict,
    NotConnected,
    NotSupported,
    RejectedByDevice,
    Timeout,
    Unreachable,
    ValidationFailed,
)
from nos_adapter.types import (
    Capabilities,
    Change,
    ChangeOp,
    CommitResult,
    Fault,
    FaultCode,
    FaultEffect,
    FingerprintKind,
    FingerprintValue,
    NativeStep,
    Notification,
    NotificationKind,
    NotificationSeverity,
    Plan,
    RollbackStrategy,
)

__version__ = "0.1.0"

__all__ = [
    "Adapter",
    "AdapterFault",
    "AuthFailed",
    "Capabilities",
    "Change",
    "ChangeOp",
    "CommitResult",
    "Conflict",
    "Credentials",
    "Fault",
    "FaultCode",
    "FaultEffect",
    "FingerprintKind",
    "FingerprintValue",
    "NativeStep",
    "NotConnected",
    "NotSupported",
    "Notification",
    "NotificationKind",
    "NotificationSeverity",
    "Plan",
    "RejectedByDevice",
    "RollbackStrategy",
    "Timeout",
    "Unreachable",
    "ValidationFailed",
]
