---
rfc: 6020
section: "9.6.4"
titre: "The enum Statement"
nso_version: "6.7"
---
9.6.4.  The enum Statement


   The "enum" statement, which is a substatement to the "type"
   statement, MUST be present if the type is "enumeration".  It is
   repeatedly used to specify each assigned name of an enumeration type.
   It takes as an argument a string which is the assigned name.  The
   string MUST NOT be empty and MUST NOT have any leading or trailing
   whitespace characters.  The use of Unicode control codes SHOULD be
   avoided.

   The statement is optionally followed by a block of substatements that
   holds detailed enum information.









[](https://www.rfc-editor.org/rfc/rfc6020)



   All assigned names in an enumeration MUST be unique.


