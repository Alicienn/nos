---
rfc: 6020
section: "7.10.2"
titre: "XML Mapping Rules"
nso_version: "6.7"
---
7.10.2.  XML Mapping Rules


   An anyxml node is encoded as an XML element.  The element's local
   name is the anyxml's identifier, and its namespace is the module's
   XML namespace (see 
Section 7.1.3
).  The value of the anyxml node is
   encoded as XML content of this element.

   Note that any prefixes used in the encoding are local to each
   instance encoding.  This means that the same XML may be encoded
   differently by different implementations.


