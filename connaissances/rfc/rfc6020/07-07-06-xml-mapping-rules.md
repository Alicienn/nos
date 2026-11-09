---
rfc: 6020
section: "7.7.6"
titre: "XML Mapping Rules"
nso_version: "6.7"
---
7.7.6.  XML Mapping Rules


   A leaf-list node is encoded as a series of XML elements.  Each
   element's local name is the leaf-list's identifier, and its namespace
   is the module's XML namespace (see 
Section 7.1.3
).

   The value of each leaf-list entry is encoded to XML according to the
   type, and sent as character data in the element.

   The XML elements representing leaf-list entries MUST appear in the
   order specified by the user if the leaf-list is "ordered-by user";
   otherwise, the order is implementation-dependent.  The XML elements









[](https://www.rfc-editor.org/rfc/rfc6020)



   representing leaf-list entries MAY be interleaved with other sibling
   elements, unless the leaf-list defines RPC input or output
   parameters.

   See 
Section 7.7.8
 for an example.


