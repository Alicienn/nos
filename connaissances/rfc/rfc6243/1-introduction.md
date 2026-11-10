---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "1"
titre: "Introduction"
pages: [3, 3]

---

<!-- page: 3 -->

# 1. Introduction

The NETCONF protocol [RFC6241] defines ways to read configuration and
state data from a NETCONF server.  Part of the configuration data may
not be set by the NETCONF client, but rather by a default value from
the data model.  In many situations the NETCONF client has a priori
knowledge about default data, so the NETCONF server does not need to
send it to the client.  A priori knowledge can be obtained, e.g.,
from a document formally describing the data models supported by the
NETCONF server.

It can be important for a client to know exactly how a server
implementation will handle default data.  There are subtle
differences in some protocol operations where the default-handling
behavior of the server will affect the outcome of the operation.
