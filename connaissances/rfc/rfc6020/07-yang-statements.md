---
rfc: 6020
section: "7"
titre: "YANG Statements"
nso_version: "6.7"
---
7.  YANG Statements


   The following sections describe all of the YANG statements.

   Note that even a statement that does not have any substatements
   defined in YANG can have vendor-specific extensions as substatements.
   For example, the "description" statement does not have any
   substatements defined in YANG, but the following is legal:

     description "some text" {
         acme:documentation-flag 5;
     }


