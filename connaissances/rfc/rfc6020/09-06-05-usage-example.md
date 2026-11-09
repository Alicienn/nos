---
rfc: 6020
section: "9.6.5"
titre: "Usage Example"
nso_version: "6.7"
---
9.6.5.  Usage Example


     leaf myenum {
         type enumeration {
             enum zero;
             enum one;
             enum seven {
                 value 7;
             }
         }
     }

   The lexical representation of the leaf "myenum" with value "seven"
   is:

     <myenum>seven</myenum>










[](https://www.rfc-editor.org/rfc/rfc6020)




