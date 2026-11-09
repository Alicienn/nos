---
rfc: 6020
section: "9.7.4"
titre: "The bit Statement"
nso_version: "6.7"
---
9.7.4.  The bit Statement


   The "bit" statement, which is a substatement to the "type" statement,
   MUST be present if the type is "bits".  It is repeatedly used to
   specify each assigned named bit of a bits type.  It takes as an
   argument a string that is the assigned name of the bit.  It is
   followed by a block of substatements that holds detailed bit
   information.  The assigned name follows the same syntax rules as an
   identifier (see 
Section 6.2
).

   All assigned names in a bits type MUST be unique.


