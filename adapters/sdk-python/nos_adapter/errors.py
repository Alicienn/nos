"""Typed faults raised by adapter code and mapped to `AdapterFault` messages on the wire."""

from __future__ import annotations

from nos_adapter.types import FaultCode, FaultEffect


class AdapterFault(Exception):
    """Base fault: carries the protocol fields `code`, `message`, `effect` and `retryable`."""

    default_code = FaultCode.INTERNAL
    default_retryable = False

    def __init__(
        self,
        message: str = "",
        *,
        effect: FaultEffect = FaultEffect.UNCHANGED,
        retryable: bool | None = None,
        code: FaultCode | None = None,
    ) -> None:
        super().__init__(message)
        self.code = self.default_code if code is None else code
        self.message = message
        self.effect = effect
        self.retryable = self.default_retryable if retryable is None else retryable

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(code={self.code.name}, message={self.message!r}, "
            f"effect={self.effect.name}, retryable={self.retryable})"
        )


class Unreachable(AdapterFault):
    """The device cannot be reached."""

    default_code = FaultCode.UNREACHABLE
    default_retryable = True


class AuthFailed(AdapterFault):
    """The device refused the credentials."""

    default_code = FaultCode.AUTH_FAILED


class Timeout(AdapterFault):
    """The device did not answer in time."""

    default_code = FaultCode.TIMEOUT
    default_retryable = True


class RejectedByDevice(AdapterFault):
    """The device rejected the request."""

    default_code = FaultCode.REJECTED_BY_DEVICE


class ValidationFailed(AdapterFault):
    """The request is invalid for this adapter's model."""

    default_code = FaultCode.VALIDATION


class Conflict(AdapterFault):
    """The device changed under the transaction."""

    default_code = FaultCode.CONFLICT


class NotSupported(AdapterFault):
    """The adapter does not implement this operation."""

    default_code = FaultCode.NOT_SUPPORTED


class NotConnected(AdapterFault):
    """No session is open for this device; NOS will call `connect` again."""

    default_code = FaultCode.NOT_CONNECTED
    default_retryable = True
