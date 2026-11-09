---
rfc: 6020
section: "7.12"
titre: "The uses Statement"
nso_version: "6.7"
---
7.12.  The uses Statement


   The "uses" statement is used to reference a "grouping" definition.
   It takes one argument, which is the name of the grouping.

   The effect of a "uses" reference to a grouping is that the nodes
   defined by the grouping are copied into the current schema tree, and
   then updated according to the "refine" and "augment" statements.

   The identifiers defined in the grouping are not bound to a namespace
   until the contents of the grouping are added to the schema tree via a
   "uses" statement that does not appear inside a "grouping" statement,
   at which point they are bound to the namespace of the current module.



























[](https://www.rfc-editor.org/rfc/rfc6020)




