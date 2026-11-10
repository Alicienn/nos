---
source: "rfc6022.txt"
version_doc: "rfc"
rfc: 6022
section: "6"
titre: "Security Considerations"
pages: [25, 25]

---

<!-- page: 25 -->

# 6. Security Considerations

The YANG module defined in this memo is designed to be accessed via
the NETCONF protocol [RFC4741].  The lowest NETCONF layer is the
secure transport layer and the mandatory to implement secure
transport is SSH [RFC4742].

Some of the readable data nodes in this YANG module may be considered
sensitive or vulnerable in some network environments.  It is thus
important to control read access (e.g., via get, get-config, or
notification) to these data nodes.

These are the containers, list nodes, and data nodes with their
specific sensitivity/vulnerability:

/netconf-state/sessions/session/username:  Contains identity
   information that could be used in an attempt to authenticate with
   the server.

   This username is only meant for monitoring, and SHOULD NOT be used
   for other purposes, such as access control, without a detailed
   discussion of the limitations of this reported username.  For
   example, it is possible that server A and server B might report
   the same username, but these might be for different persons.
