---
rfc: 6020
section: "9.9"
titre: "The leafref Built-In Type"
nso_version: "6.7"
---
9.9.  The leafref Built-In Type


   The leafref type is used to reference a particular leaf instance in
   the data tree.  The "path" substatement (
Section 9.9.2
) selects a set
   of leaf instances, and the leafref value space is the set of values
   of these leaf instances.

   If the leaf with the leafref type represents configuration data, the
   leaf it refers to MUST also represent configuration.  Such a leaf
   puts a constraint on valid data.  All leafref nodes MUST reference
   existing leaf instances or leafs with default values in use (see
   
Section 7.6.1
) for the data to be valid.  This constraint is enforced
   according to the rules in 
Section 8
.

   There MUST NOT be any circular chains of leafrefs.

   If the leaf that the leafref refers to is conditional based on one or
   more features (see 
Section 7.18.2
), then the leaf with the leafref
   type MUST also be conditional based on at least the same set of
   features.


