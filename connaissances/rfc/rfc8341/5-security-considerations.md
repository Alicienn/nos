---
source: "rfc8341.html"
version_doc: "rfc"
rfc: 8341
section: "5"
titre: "Security Considerations"
pages: [42, 43]

---

<!-- page: 42 -->

# 5. Security Considerations

The YANG module specified in this document defines a schema for data
that is designed to be accessed via network management protocols such
as NETCONF [RFC6241] or RESTCONF [RFC8040].  The lowest NETCONF layer
is the secure transport layer, and the mandatory-to-implement secure
transport is Secure Shell (SSH) [RFC6242].  The lowest RESTCONF layer
is HTTPS, and the mandatory-to-implement secure transport is TLS
[RFC5246].

The NETCONF access control model [RFC8341] provides the means to
restrict access for particular NETCONF or RESTCONF users to a
preconfigured subset of all available NETCONF or RESTCONF protocol
operations and content.

There is a risk related to the lack of access control enforcement for
the RESTCONF OPTIONS and PATCH methods.  The risk here is that the
response to OPTIONS and PATCH may vary based on the presence or
absence of a resource corresponding to the URL's path.  If this is
the case, then it can be used to trivially probe for the presence or
absence of values within a tree.  Therefore, a server MUST NOT vary

<!-- page: 43 -->
its responses based on the existence of the underlying resource,
which would indicate the presence or absence of resource instances.
In particular, servers should not expose any instance information
before ensuring that the client has the necessary access permissions
to obtain that information.  In such cases, servers are expected to
always return the "access-denied" error response.

There are a number of data nodes defined in this YANG module that are
writable/creatable/deletable (i.e., config true, which is the
default).  These data nodes may be considered sensitive or vulnerable
in some network environments.  Write operations (e.g., edit-config)
to these data nodes without proper protection can have a negative
effect on network operations.  These are the subtrees and data nodes
and their sensitivity/vulnerability:

o  /nacm: The entire /nacm subtree is related to security.  Refer to
   the following sections for more details.

This section highlights the issues for an administrator to consider
when configuring a NETCONF server with the NACM.
