---
source: "rfc7895.txt"
version_doc: "rfc"
rfc: 7895
section: "1"
titre: "Introduction"
pages: [2, 3]

---

<!-- page: 2 -->

# 1. Introduction

There is a need for standard mechanisms to identify the YANG modules
and submodules that are in use by a server that implements YANG data
models.  If a large number of YANG modules are utilized by the
server, then the YANG library contents needed can be relatively
large.  This information changes very infrequently, so it is
important that clients be able to cache the YANG library contents and
easily identify whether their cache is out of date.

YANG library information can be different on every server and can
change at runtime or across a server reboot.

If the server implements multiple protocols to access the YANG-
defined data, each such protocol has its own conceptual instantiation
of the YANG library.

The following information is needed by a client application (for each
YANG module in the library) to fully utilize the YANG data modeling
language:

o  name: The name of the YANG module.

o  revision: Each YANG module and submodule within the library has a
   revision.  This is derived from the most recent revision statement
   within the module or submodule.  If no such revision statement
   exists, the module's or submodule's revision is the zero-length
   string.

<!-- page: 3 -->
o  submodule list: The name and revision of each submodule used by
   the module MUST be identified.

o  feature list: The name of each YANG feature supported by the
   server MUST be identified.

o  deviation list: The name of each YANG module used for deviation
   statements MUST be identified.
