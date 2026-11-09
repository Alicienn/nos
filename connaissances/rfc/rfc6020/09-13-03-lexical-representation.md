---
rfc: 6020
section: "9.13.3"
titre: "Lexical Representation"
nso_version: "6.7"
---
9.13.3.  Lexical Representation


   An instance-identifier value is lexically represented as a string.
   All node names in an instance-identifier value MUST be qualified with
   explicit namespace prefixes, and these prefixes MUST be declared in
   the XML namespace scope in the instance-identifier's XML element.

   Any prefixes used in the encoding are local to each instance
   encoding.  This means that the same instance-identifier may be
   encoded differently by different implementations.


