---
rfc: 6020
section: "9.4.5"
titre: "Usage Example"
nso_version: "6.7"
---
9.4.5.  Usage Example


     typedef my-base-str-type {
         type string {
             length "1..255";
         }
     }

     type my-base-str-type {
         // legal length refinement
         length "11 | 42..max"; // 11 | 42..255
     }

     type my-base-str-type {
         // illegal length refinement
         length "1..999";
     }










[](https://www.rfc-editor.org/rfc/rfc6020)




