---
rfc: 6020
section: "7.16"
titre: "The identity Statement"
nso_version: "6.7"
---
7.16.  The identity Statement


   The "identity" statement is used to define a new globally unique,
   abstract, and untyped identity.  Its only purpose is to denote its
   name, semantics, and existence.  An identity can either be defined
   from scratch or derived from a base identity.  The identity's
   argument is an identifier that is the name of the identity.  It is
   followed by a block of substatements that holds detailed identity
   information.

   The built-in datatype "identityref" (see 
Section 9.10
) can be used to
   reference identities within a data model.


