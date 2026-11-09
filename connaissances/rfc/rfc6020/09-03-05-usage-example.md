---
rfc: 6020
section: "9.3.5"
titre: "Usage Example"
nso_version: "6.7"
---
9.3.5.  Usage Example


     typedef my-decimal {
         type decimal64 {
             fraction-digits 2;
             range "1 .. 3.14 | 10 | 20..max";
         }
     }


