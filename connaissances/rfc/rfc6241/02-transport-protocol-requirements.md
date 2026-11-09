---
rfc: 6241
section: "2"
titre: "Transport Protocol Requirements"
nso_version: "6.7"
---
2.  Transport Protocol Requirements


   NETCONF uses an RPC-based communication paradigm.  A client sends a
   series of one or more RPC request messages, which cause the server to
   respond with a corresponding series of RPC reply messages.

   The NETCONF protocol can be layered on any transport protocol that
   provides the required set of functionality.  It is not bound to any
   particular transport protocol, but allows a mapping to define how it
   can be implemented over any specific protocol.

   The transport protocol MUST provide a mechanism to indicate the
   session type (client or server) to the NETCONF protocol layer.

   This section details the characteristics that NETCONF requires from
   the underlying transport protocol.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-2.1)
