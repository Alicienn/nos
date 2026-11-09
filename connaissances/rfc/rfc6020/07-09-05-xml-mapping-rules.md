---
rfc: 6020
section: "7.9.5"
titre: "XML Mapping Rules"
nso_version: "6.7"
---
7.9.5.  XML Mapping Rules


   The choice and case nodes are not visible in XML.

   The child nodes of the selected "case" statement MUST be encoded in
   the same order as they are defined in the "case" statement if they
   are part of an RPC input or output parameter definition.  Otherwise,
   the subelements are encoded in any order.


