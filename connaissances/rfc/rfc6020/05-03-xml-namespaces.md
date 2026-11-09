---
rfc: 6020
section: "5.3"
titre: "XML Namespaces"
nso_version: "6.7"
---
5.3.  XML Namespaces


   All YANG definitions are specified within a module that is bound to a
   particular XML namespace [
XML-NAMES
], which is a globally unique URI
   [
[RFC3986](https://www.rfc-editor.org/rfc/rfc3986)
].  A NETCONF client or server uses the namespace during XML
   encoding of data.

   Namespaces for modules published in RFC streams [
[RFC4844](https://www.rfc-editor.org/rfc/rfc4844)
] MUST be
   assigned by IANA, see 
Section 14
.

   Namespaces for private modules are assigned by the organization
   owning the module without a central registry.  Namespace URIs MUST be
   chosen so they cannot collide with standard or other enterprise
   namespaces, for example by using the enterprise or organization name
   in the namespace.

   The "namespace" statement is covered in 
Section 7.1.3
.


