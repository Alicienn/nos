---
rfc: 6241
section: "1.3"
titre: "Capabilities"
nso_version: "6.7"
---
1.3.  Capabilities


   A NETCONF capability is a set of functionality that supplements the
   base NETCONF specification.  The capability is identified by a
   uniform resource identifier (URI) [
[RFC3986](https://www.rfc-editor.org/rfc/rfc3986)
].

   Capabilities augment the base operations of the device, describing
   both additional operations and the content allowed inside operations.
   The client can discover the server's capabilities and use any
   additional operations, parameters, and content defined by those
   capabilities.

   The capability definition might name one or more dependent
   capabilities.  To support a capability, the server MUST support any
   capabilities upon which it depends.

   
[Section 8](https://www.rfc-editor.org/rfc/rfc6241.html#section-8)
 defines the capabilities exchange that allows the client to
   discover the server's capabilities.  
[Section 8](https://www.rfc-editor.org/rfc/rfc6241.html#section-8)
 also lists the set of
   capabilities defined in this document.

   Additional capabilities can be defined at any time in external
   documents, allowing the set of capabilities to expand over time.
   Standards bodies can define standardized capabilities, and
   implementations can define proprietary ones.  A capability URI MUST
   sufficiently distinguish the naming authority to avoid naming
   collisions.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-1.4)
