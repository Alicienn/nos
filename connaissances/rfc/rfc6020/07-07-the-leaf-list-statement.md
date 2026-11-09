---
rfc: 6020
section: "7.7"
titre: "The leaf-list Statement"
nso_version: "6.7"
---
7.7.  The leaf-list Statement


   Where the "leaf" statement is used to define a simple scalar variable
   of a particular type, the "leaf-list" statement is used to define an
   array of a particular type.  The "leaf-list" statement takes one
   argument, which is an identifier, followed by a block of
   substatements that holds detailed leaf-list information.

   The values in a leaf-list MUST be unique.

   Conceptually, the values in the data tree are always in the canonical
   form (see 
Section 9.1
).

   If the type referenced by the leaf-list has a default value, it has
   no effect in the leaf-list.


