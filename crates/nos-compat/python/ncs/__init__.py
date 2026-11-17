"""Package `ncs` of NOS: Python API compatible with NSO's, for service packages.

Reproduces the public NAMES of NSO's Python API for compatibility (BRIEF-JUR-4); no
code, no documentation text and no example from NSO is reused. The API talks to the
server over gRPC (BRIEF-PROD-1); it requires Python 3.10 or later.

Contract of WP602; this file is then owned by WP615 (which keeps `__nos_compat__`)."""

# API version of the project ("api") and emulated NSO version ("ncs").
__nos_compat__ = {"api": "1", "ncs": "6.1.21"}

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

from ncs import maapi, maagic, application, template, log, dp, cdb  # noqa: E402,F401
