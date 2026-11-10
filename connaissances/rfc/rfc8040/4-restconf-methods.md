---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "4"
titre: "RESTCONF Methods"
pages: [42, 43]

---

<!-- page: 42 -->

# 4. RESTCONF Methods

The RESTCONF protocol uses HTTP methods to identify the CRUD
operations requested for a particular resource.

The following table shows how the RESTCONF operations relate to
NETCONF protocol operations.

+----------+-------------------------------------------------------+
| RESTCONF | NETCONF                                               |
+----------+-------------------------------------------------------+
| OPTIONS  | none                                                  |
|          |                                                       |
| HEAD     | <get-config>, <get>                                   |
|          |                                                       |
| GET      | <get-config>, <get>                                   |
|          |                                                       |
| POST     | <edit-config> (nc:operation="create")                 |
|          |                                                       |
| POST     | invoke an RPC operation                               |
|          |                                                       |
| PUT      | <copy-config> (PUT on datastore)                      |
|          |                                                       |
| PUT      | <edit-config> (nc:operation="create/replace")         |
|          |                                                       |
| PATCH    | <edit-config> (nc:operation depends on PATCH content) |
|          |                                                       |
| DELETE   | <edit-config> (nc:operation="delete")                 |
+----------+-------------------------------------------------------+

                      CRUD Methods in RESTCONF

The "remove" edit operation attribute for the NETCONF <edit-config>
RPC operation is not supported by the HTTP DELETE method.  The
resource must exist or the DELETE method will fail.  The PATCH method
is equivalent to a "merge" edit operation when using a plain patch
(see Section 4.6.1); other media types may provide more granular
control.

Access control mechanisms are used to limit what CRUD operations can
be used.  In particular, RESTCONF is compatible with the NETCONF
Access Control Model (NACM) [RFC6536], as there is a specific mapping
between RESTCONF and NETCONF operations.  The resource path needs to
be converted internally by the server to the corresponding YANG
instance identifier.  Using this information, the server can apply
the NACM access control rules to RESTCONF messages.

<!-- page: 43 -->
The server MUST NOT allow any RESTCONF operation for any resources
that the client is not authorized to access.

The implementation of all methods (except PATCH [RFC5789]) is defined
in [RFC7231].  This section defines the RESTCONF protocol usage for
each HTTP method.
