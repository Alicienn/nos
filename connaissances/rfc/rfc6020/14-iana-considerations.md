---
rfc: 6020
section: "14"
titre: "IANA Considerations"
nso_version: "6.7"
---
14.  IANA Considerations


   This document defines a registry for YANG module and submodule names.
   The name of the registry is "YANG Module Names".

   The registry shall record for each entry:

   o  the name of the module or submodule

   o  for modules, the assigned XML namespace

   o  for modules, the prefix of the module

   o  for submodules, the name of the module it belongs to

   o  a reference to the (sub)module's documentation (e.g., the RFC
      number)

   There are no initial assignments.

   For allocation, RFC publication is required as per 
[RFC 5226](https://www.rfc-editor.org/rfc/rfc5226)

   [
[RFC5226](https://www.rfc-editor.org/rfc/rfc5226)
].  All registered YANG module names MUST comply with the
   rules for identifiers stated in 
Section 6.2
, and MUST have a module
   name prefix.

   The module name prefix 'ietf-' is reserved for IETF stream documents
   [
[RFC4844](https://www.rfc-editor.org/rfc/rfc4844)
], while the module name prefix 'irtf-' is reserved for IRTF
   stream documents.  Modules published in other RFC streams MUST have a
   similar suitable prefix.

   All module and submodule names in the registry MUST be unique.

   All XML namespaces in the registry MUST be unique.

   This document registers two URIs for the YANG and YIN XML namespaces
   in the IETF XML registry [
[RFC3688](https://www.rfc-editor.org/rfc/rfc3688)
].  Following the format in 
[RFC](https://www.rfc-editor.org/rfc/rfc3688)

   
[3688](https://www.rfc-editor.org/rfc/rfc3688)
, the following have been registered.

     URI: urn:ietf:params:xml:ns:yang:yin:1








[](https://www.rfc-editor.org/rfc/rfc6020)



     URI: urn:ietf:params:xml:ns:yang:1

     Registrant Contact: The IESG.

     XML: N/A, the requested URIs are XML namespaces.

   This document registers two new media types as defined in the
   following sections.


