---
rfc: 6020
section: "7.3.4"
titre: "The typedef's default Statement"
nso_version: "6.7"
---
7.3.4.  The typedef's default Statement


   The "default" statement takes as an argument a string that contains a
   default value for the new type.

   The value of the "default" statement MUST be valid according to the
   type specified in the "type" statement.

   If the base type has a default value, and the new derived type does
   not specify a new default value, the base type's default value is
   also the default value of the new derived type.








[](https://www.rfc-editor.org/rfc/rfc6020)



   If the type's default value is not valid according to the new
   restrictions specified in a derived type or leaf definition, the
   derived type or leaf definition MUST specify a new default value
   compatible with the restrictions.


