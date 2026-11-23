"""Error hierarchy and NSO/ConfD error code constants for the `ncs` Python API.

Provides `ncs.error.Error` (with `confd_errno`) and standard `ERR_*` constants matching compatibility target."""

__all__ = [
    "EOF",
    "Error",
    "ERR_NOEXISTS",
    "ERR_ALREADY_EXISTS",
    "ERR_ACCESS_DENIED",
    "ERR_NOT_WRITABLE",
    "ERR_BADTYPE",
    "ERR_NOTCREATABLE",
    "ERR_NOTDELETABLE",
    "ERR_BADPATH",
    "ERR_NOSTACK",
    "ERR_LOCKED",
    "ERR_INUSE",
    "ERR_NOTSET",
    "ERR_NON_UNIQUE",
    "ERR_BAD_KEYREF",
    "ERR_TOO_FEW_ELEMS",
    "ERR_TOO_MANY_ELEMS",
    "ERR_BADSTATE",
    "ERR_INTERNAL",
    "ERR_EXTERNAL",
    "ERR_MALLOC",
    "ERR_PROTOUSAGE",
    "ERR_NOSESSION",
    "ERR_TOOMANYTRANS",
    "ERR_OS",
    "ERR_HA_CONNECT",
    "ERR_HA_CLOSED",
    "ERR_HA_BADFXS",
    "ERR_HA_BADTOKEN",
    "ERR_HA_BADNAME",
    "ERR_HA_BIND",
    "ERR_HA_NOTICK",
    "ERR_VALIDATION_WARNING",
    "ERR_SUBAGENT_DOWN",
    "ERR_LIB_NOT_INITIALIZED",
    "ERR_TOO_MANY_SESSIONS",
    "ERR_BAD_CONFIG",
    "ERR_RESOURCE_DENIED",
    "ERR_INCONSISTENT_VALUE",
    "ERR_APPLICATION_INTERNAL",
    "ERR_UNSET_CHOICE",
    "ERR_MUST_FAILED",
    "ERR_MISSING_INSTANCE",
    "ERR_INVALID_INSTANCE",
    "ERR_UNAVAILABLE",
    "ERR_EOF",
    "ERR_NOTMOVABLE",
    "ERR_HA_WITHDRAWN",
    "ERR_HA_BADCONFIG",
    "ERR_ABORTED",
    "ERR_NOTIMPLEMENTED",
    "ERR_TRANSACTION_CONFLICT",
    "ERR_TIMEOUT",
]

ERR_NOEXISTS = 1
ERR_ALREADY_EXISTS = 2
ERR_ACCESS_DENIED = 3
ERR_NOT_WRITABLE = 4
ERR_BADTYPE = 5
ERR_NOTCREATABLE = 6
ERR_NOTDELETABLE = 7
ERR_BADPATH = 8
ERR_NOSTACK = 9
ERR_LOCKED = 10
ERR_INUSE = 11
ERR_NOTSET = 12
ERR_NON_UNIQUE = 13
ERR_BAD_KEYREF = 14
ERR_TOO_FEW_ELEMS = 15
ERR_TOO_MANY_ELEMS = 16
ERR_BADSTATE = 17
ERR_INTERNAL = 18
ERR_EXTERNAL = 19
ERR_MALLOC = 20
ERR_PROTOUSAGE = 21
ERR_NOSESSION = 22
ERR_TOOMANYTRANS = 23
ERR_OS = 24
ERR_HA_CONNECT = 25
ERR_HA_CLOSED = 26
ERR_HA_BADFXS = 27
ERR_HA_BADTOKEN = 28
ERR_HA_BADNAME = 29
ERR_HA_BIND = 30
ERR_HA_NOTICK = 31
ERR_VALIDATION_WARNING = 32
ERR_SUBAGENT_DOWN = 33
ERR_LIB_NOT_INITIALIZED = 34
ERR_TOO_MANY_SESSIONS = 35
ERR_BAD_CONFIG = 36
ERR_RESOURCE_DENIED = 37
ERR_INCONSISTENT_VALUE = 38
ERR_APPLICATION_INTERNAL = 39
ERR_UNSET_CHOICE = 40
ERR_MUST_FAILED = 41
ERR_MISSING_INSTANCE = 42
ERR_INVALID_INSTANCE = 43
ERR_UNAVAILABLE = 44
ERR_EOF = 45
ERR_NOTMOVABLE = 46
ERR_HA_WITHDRAWN = 47
ERR_HA_BADCONFIG = 48
ERR_ABORTED = 55
ERR_NOTIMPLEMENTED = 60
ERR_TRANSACTION_CONFLICT = 70
ERR_TIMEOUT = 77


class Error(Exception):
    """Base error raised by `ncs` operations, carrying `confd_errno`."""

    def __init__(self, message="", confd_errno=0, path=None, code=None):
        super().__init__(message)
        self.message = message
        self.confd_errno = confd_errno
        self.path = path
        self.code = code

    def __str__(self):
        return self.message


class EOF(Error):
    """Raised when the underlying connection is closed unexpectedly."""

    def __init__(self, message="end of file"):
        super().__init__(message, confd_errno=ERR_EOF)
