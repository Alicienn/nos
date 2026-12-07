"""Package `ncs` of NOS: Python API compatible with NSO's, for service packages.

Reproduces the public NAMES of NSO's Python API for compatibility (BRIEF-JUR-4); no
code, no documentation text and no example from NSO is reused. The API talks to the
server over gRPC (BRIEF-PROD-1); it requires Python 3.10 or later.

Contract of WP602; this file is then owned by WP615 (which keeps `__nos_compat__`)."""

# API version of the project ("api") and emulated NSO version ("ncs").
__nos_compat__ = {"api": "1", "ncs": "6.1.21"}

# Return status constants (NSO / ConfD).
CONFD_OK = 0
CONFD_ERR = -1

# High-level constants (interoperability facts) read by client code: `ncs.RUNNING`...
CANDIDATE = 1
RUNNING = 2
STARTUP = 3
OPERATIONAL = 4
READ = 1
READ_WRITE = 2
PROTO_TCP = 1
MOP_CREATED = 1
MOP_DELETED = 2
MOP_MODIFIED = 3
MOP_VALUE_SET = 4
MOP_MOVED_AFTER = 5
MOP_ATTR_SET = 6
ITER_STOP = 0
ITER_RECURSE = 1
ITER_CONTINUE = 2

# Error code constants re-exported at top level (`ncs.ERR_NOEXISTS`, ...).
from ncs.error import (  # noqa: E402,F401
    ERR_ABORTED,
    ERR_ACCESS_DENIED,
    ERR_ALREADY_EXISTS,
    ERR_APPLICATION_INTERNAL,
    ERR_BADPATH,
    ERR_BADSTATE,
    ERR_BADTYPE,
    ERR_BAD_CONFIG,
    ERR_BAD_KEYREF,
    ERR_EOF,
    ERR_EXTERNAL,
    ERR_HA_BADCONFIG,
    ERR_HA_BADFXS,
    ERR_HA_BADNAME,
    ERR_HA_BADTOKEN,
    ERR_HA_BIND,
    ERR_HA_CLOSED,
    ERR_HA_CONNECT,
    ERR_HA_NOTICK,
    ERR_HA_WITHDRAWN,
    ERR_INCONSISTENT_VALUE,
    ERR_INTERNAL,
    ERR_INUSE,
    ERR_INVALID_INSTANCE,
    ERR_LIB_NOT_INITIALIZED,
    ERR_LOCKED,
    ERR_MALLOC,
    ERR_MISSING_INSTANCE,
    ERR_MUST_FAILED,
    ERR_NOEXISTS,
    ERR_NON_UNIQUE,
    ERR_NOSESSION,
    ERR_NOSTACK,
    ERR_NOTCREATABLE,
    ERR_NOTDELETABLE,
    ERR_NOTIMPLEMENTED,
    ERR_NOTMOVABLE,
    ERR_NOTSET,
    ERR_NOT_WRITABLE,
    ERR_OS,
    ERR_PROTOUSAGE,
    ERR_RESOURCE_DENIED,
    ERR_SUBAGENT_DOWN,
    ERR_TIMEOUT,
    ERR_TOOMANYTRANS,
    ERR_TOO_FEW_ELEMS,
    ERR_TOO_MANY_ELEMS,
    ERR_TOO_MANY_SESSIONS,
    ERR_TRANSACTION_CONFLICT,
    ERR_UNAVAILABLE,
    ERR_UNSET_CHOICE,
    ERR_VALIDATION_WARNING,
)

from ncs import (  # noqa: E402,F401
    application,
    cdb,
    dp,
    error,
    experimental,
    log,
    maagic,
    maapi,
    resource_manager,
    template,
)
