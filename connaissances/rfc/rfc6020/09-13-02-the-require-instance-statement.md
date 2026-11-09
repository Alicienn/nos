---
rfc: 6020
section: "9.13.2"
titre: "The require-instance Statement"
nso_version: "6.7"
---
9.13.2.  The require-instance Statement


   The "require-instance" statement, which is a substatement to the
   "type" statement, MAY be present if the type is
   "instance-identifier".  It takes as an argument the string "true" or
   "false".  If this statement is not present, it defaults to "true".

   If "require-instance" is "true", it means that the instance being
   referred MUST exist for the data to be valid.  This constraint is
   enforced according to the rules in 
Section 8
.

   If "require-instance" is "false", it means that the instance being
   referred MAY exist in valid data.


