---
rfc: 6020
section: "7.7.4"
titre: "The max-elements Statement"
nso_version: "6.7"
---
7.7.4.  The max-elements Statement


   The "max-elements" statement, which is optional, takes as an argument
   a positive integer or the string "unbounded", which puts a constraint
   on valid list entries.  A valid leaf-list or list always has at most
   max-elements entries.









[](https://www.rfc-editor.org/rfc/rfc6020)



   If no "max-elements" statement is present, it defaults to
   "unbounded".

   The "max-elements" constraint is enforced according to the rules in
   
Section 8
.


