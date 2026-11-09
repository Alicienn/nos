---
rfc: 6020
section: "7.8.3"
titre: "The list's unique Statement"
nso_version: "6.7"
---
7.8.3.  The list's unique Statement


   The "unique" statement is used to put constraints on valid list
   entries.  It takes as an argument a string that contains a space-
   separated list of schema node identifiers, which MUST be given in the
   descendant form (see the rule "descendant-schema-nodeid" in
   
Section 12
).  Each such schema node identifier MUST refer to a leaf.

   If one of the referenced leafs represents configuration data, then
   all of the referenced leafs MUST represent configuration data.

   The "unique" constraint specifies that the combined values of all the
   leaf instances specified in the argument string, including leafs with
   default values, MUST be unique within all list entry instances in
   which all referenced leafs exist.  The constraint is enforced
   according to the rules in 
Section 8
.

   The unique string syntax is formally defined by the rule "unique-arg"
   in 
Section 12
.


