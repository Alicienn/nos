---
rfc: 6020
section: "7.1.2"
titre: "The yang-version Statement"
nso_version: "6.7"
---
7.1.2.  The yang-version Statement


   The optional "yang-version" statement specifies which version of the
   YANG language was used in developing the module.  The statement's
   argument is a string.  If present, it MUST contain the value "1",
   which is the current YANG version and the default value.

   Handling of the "yang-version" statement for versions other than "1"
   (the version defined here) is out of scope for this specification.
   Any document that defines a higher version will need to define the
   backward compatibility of such a higher version.












[](https://www.rfc-editor.org/rfc/rfc6020)




