---
rfc: 6020
section: "9.4.7"
titre: "Usage Example"
nso_version: "6.7"
---
9.4.7.  Usage Example


   With the following type:

     type string {
         length "0..4";
         pattern "[0-9a-fA-F]*";
     }

   the following strings match:

     AB          // legal
     9A00        // legal

   and the following strings do not match:

     00ABAB      // illegal, too long
     xx00        // illegal, bad characters












[](https://www.rfc-editor.org/rfc/rfc6020)




