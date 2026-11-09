---
rfc: 6241
section: "7"
titre: "Protocol Operations"
nso_version: "6.7"
---
7.  Protocol Operations


   The NETCONF protocol provides a small set of low-level operations to
   manage device configurations and retrieve device state information.
   The base protocol provides operations to retrieve, configure, copy,
   and delete configuration datastores.  Additional operations are
   provided, based on the capabilities advertised by the device.

   The base protocol includes the following protocol operations:

   o  get

   o  get-config

   o  edit-config

   o  copy-config

   o  delete-config

   o  lock

   o  unlock

   o  close-session

   o  kill-session

   A protocol operation can fail for various reasons, including
   "operation not supported".  An initiator SHOULD NOT assume that any
   operation will always succeed.  The return values in any RPC reply
   SHOULD be checked for error responses.

   The syntax and XML encoding of the protocol operations are formally
   defined in the YANG module in 
[Appendix C](https://www.rfc-editor.org/rfc/rfc6241.html#appendix-C)
.  The following sections
   describe the semantics of each protocol operation.


[](https://www.rfc-editor.org/rfc/rfc6241.html#section-7.1)
