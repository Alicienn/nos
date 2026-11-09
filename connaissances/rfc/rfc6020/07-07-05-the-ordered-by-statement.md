---
rfc: 6020
section: "7.7.5"
titre: "The ordered-by Statement"
nso_version: "6.7"
---
7.7.5.  The ordered-by Statement


   The "ordered-by" statement defines whether the order of entries
   within a list are determined by the user or the system.  The argument
   is one of the strings "system" or "user".  If not present, order
   defaults to "system".

   This statement is ignored if the list represents state data, RPC
   output parameters, or notification content.

   See 
Section 7.7.1
 for additional information.


