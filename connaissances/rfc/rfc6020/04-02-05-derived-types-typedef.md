---
rfc: 6020
section: "4.2.5"
titre: "Derived Types (typedef)"
nso_version: "6.7"
---
4.2.5.  Derived Types (typedef)


   YANG can define derived types from base types using the "typedef"
   statement.  A base type can be either a built-in type or a derived
   type, allowing a hierarchy of derived types.

   A derived type can be used as the argument for the "type" statement.

   YANG Example:

     typedef percent {
         type uint8 {
             range "0 .. 100";
         }
         description "Percentage";
     }

     leaf completed {
         type percent;
     }










[](https://www.rfc-editor.org/rfc/rfc6020)



   NETCONF XML Example:

     <completed>20</completed>

   The "typedef" statement is covered in 
Section 7.3
.


