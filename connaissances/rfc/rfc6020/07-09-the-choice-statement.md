---
rfc: 6020
section: "7.9"
titre: "The choice Statement"
nso_version: "6.7"
---
7.9.  The choice Statement


   The "choice" statement defines a set of alternatives, only one of
   which may exist at any one time.  The argument is an identifier,
   followed by a block of substatements that holds detailed choice
   information.  The identifier is used to identify the choice node in
   the schema tree.  A choice node does not exist in the data tree.

   A choice consists of a number of branches, defined with the "case"
   substatement.  Each branch contains a number of child nodes.  The
   nodes from at most one of the choice's branches exist at the same
   time.

   See 
Section 8.3.2
 for additional information.


















[](https://www.rfc-editor.org/rfc/rfc6020)




