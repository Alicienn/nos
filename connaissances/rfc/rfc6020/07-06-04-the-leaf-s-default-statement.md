---
rfc: 6020
section: "7.6.4"
titre: "The leaf's default Statement"
nso_version: "6.7"
---
7.6.4.  The leaf's default Statement


   The "default" statement, which is optional, takes as an argument a
   string that contains a default value for the leaf.

   The value of the "default" statement MUST be valid according to the
   type specified in the leaf's "type" statement.









[](https://www.rfc-editor.org/rfc/rfc6020)



   The "default" statement MUST NOT be present on nodes where
   "mandatory" is true.


