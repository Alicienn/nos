---
rfc: 6020
section: "7.13"
titre: "The rpc Statement"
nso_version: "6.7"
---
7.13.  The rpc Statement


   The "rpc" statement is used to define a NETCONF RPC operation.  It
   takes one argument, which is an identifier, followed by a block of
   substatements that holds detailed rpc information.  This argument is
   the name of the RPC, and is used as the element name directly under
   the <rpc> element, as designated by the substitution group
   "rpcOperation" in [
[RFC4741](https://www.rfc-editor.org/rfc/rfc4741)
].

   The "rpc" statement defines an rpc node in the schema tree.  Under
   the rpc node, a schema node with the name "input", and a schema node
   with the name "output" are also defined.  The nodes "input" and
   "output" are defined in the module's namespace.


























[](https://www.rfc-editor.org/rfc/rfc6020)




