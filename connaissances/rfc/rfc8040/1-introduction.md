---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "1"
titre: "Introduction"
pages: [5, 5]

---

<!-- page: 5 -->

# 1. Introduction

There is a need for standard mechanisms to allow Web applications to
access the configuration data, state data, data-model-specific Remote
Procedure Call (RPC) operations, and event notifications within a
networking device, in a modular and extensible manner.

This document defines a protocol based on HTTP [RFC7230] called
"RESTCONF", for configuring data defined in YANG version 1 [RFC6020]
or YANG version 1.1 [RFC7950], using the datastore concepts defined
in the Network Configuration Protocol (NETCONF) [RFC6241].

NETCONF defines configuration datastores and a set of Create, Read,
Update, Delete (CRUD) operations that can be used to access these
datastores.  NETCONF also defines a protocol for invoking these
operations.  The YANG language defines the syntax and semantics of
datastore content, configuration, state data, RPC operations, and
event notifications.

RESTCONF uses HTTP methods to provide CRUD operations on a conceptual
datastore containing YANG-defined data, which is compatible with a
server that implements NETCONF datastores.

If a RESTCONF server is co-located with a NETCONF server, then there
are protocol interactions with the NETCONF protocol; these
interactions are described in Section 1.4.  The RESTCONF server MAY
provide access to specific datastores using operation resources, as
described in Section 3.6.  The RESTCONF protocol does not specify any
mandatory operation resources.  The semantics of each operation
resource determine if and how datastores are accessed.

Configuration data and state data are exposed as resources that can
be retrieved with the GET method.  Resources representing
configuration data can be modified with the DELETE, PATCH, POST, and
PUT methods.  Data is encoded with either XML [W3C.REC-xml-20081126]
or JSON [RFC7159].

Data-model-specific RPC operations defined with the YANG "rpc" or
"action" statements can be invoked with the POST method.  Data-model-
specific event notifications defined with the YANG "notification"
statement can be accessed.
