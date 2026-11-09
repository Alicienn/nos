---
rfc: 6020
section: "7.13.4"
titre: "XML Mapping Rules"
nso_version: "6.7"
---
7.13.4.  XML Mapping Rules


   An rpc node is encoded as a child XML element to the <rpc> element
   defined in [
[RFC4741](https://www.rfc-editor.org/rfc/rfc4741)
].  The element's local name is the rpc's
   identifier, and its namespace is the module's XML namespace (see
   
Section 7.1.3
).

   Input parameters are encoded as child XML elements to the rpc node's
   XML element, in the same order as they are defined within the "input"
   statement.

   If the RPC operation invocation succeeded, and no output parameters
   are returned, the <rpc-reply> contains a single <ok/> element defined
   in [
[RFC4741](https://www.rfc-editor.org/rfc/rfc4741)
].  If output parameters are returned, they are encoded as
   child elements to the <rpc-reply> element defined in [
[RFC4741](https://www.rfc-editor.org/rfc/rfc4741)
], in
   the same order as they are defined within the "output" statement.
























[](https://www.rfc-editor.org/rfc/rfc6020)




