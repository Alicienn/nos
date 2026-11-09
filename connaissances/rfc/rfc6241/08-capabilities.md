---
rfc: 6241
section: "8"
titre: "Capabilities"
nso_version: "6.7"
---
8.  Capabilities


   This section defines a set of capabilities that a client or a server
   MAY implement.  Each peer advertises its capabilities by sending them
   during an initial capabilities exchange.  Each peer needs to
   understand only those capabilities that it might use and MUST ignore
   any capability received from the other peer that it does not require
   or does not understand.

   Additional capabilities can be defined using the template in
   
[Appendix D](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-D)
.  Future capability definitions can be published as
   standards by standards bodies or published as proprietary extensions.

   A NETCONF capability is identified with a URI.  The base capabilities
   are defined using URNs following the method described in 
[RFC 3553](https://www.rfc-editor.org/rfc/rfc3553)

   [
[RFC3553](https://www.rfc-editor.org/rfc/rfc3553)
].  Capabilities defined in this document have the following
   format:

      urn:ietf:params:netconf:capability:{name}:1.x

   where {name} is the name of the capability.  Capabilities are often
   referenced in discussions and email using the shorthand :{name}, or
   :{name}:{version} if the capability exists in multiple versions.  For
   example, the foo capability would have the formal name
   "urn:ietf:params:netconf:capability:foo:1.0" and be called ":foo".
   The shorthand form MUST NOT be used inside the protocol.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-8.1)
