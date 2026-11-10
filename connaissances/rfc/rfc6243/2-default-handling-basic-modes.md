---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "2"
titre: "Default-Handling Basic Modes"
pages: [6, 6]

---

<!-- page: 6 -->

# 2. Default-Handling Basic Modes

Not all server implementations treat default data in the same way.
Instead of forcing a single implementation strategy, this document
allows a server to advertise a particular style of default-handling,
and the client can adjust accordingly.  Client implementations are
expected to be powerful enough to support all three of the server
basic default-handling modes.

NETCONF servers report default data in different ways.  This document
specifies three standard default-handling basic modes that a server
implementer may choose from:

o  report-all

o  trim

o  explicit

A server MUST select one of the three basic modes defined in this
section for handling default data.
