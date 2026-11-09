---
rfc: 6020
section: "7.19.4"
titre: "The reference Statement"
nso_version: "6.7"
---
7.19.4.  The reference Statement


   The "reference" statement takes as an argument a string that is used
   to specify a textual cross-reference to an external document, either
   another module that defines related management information, or a
   document that provides additional information relevant to this
   definition.











[](https://www.rfc-editor.org/rfc/rfc6020)



   For example, a typedef for a "uri" data type could look like:

     typedef uri {
       type string;
       reference
         "
[RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)
: Uniform Resource Identifier (URI): Generic Syntax";
       ...
     }


