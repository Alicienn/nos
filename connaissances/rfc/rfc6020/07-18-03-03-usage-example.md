---
rfc: 6020
section: "7.18.3.3"
titre: "Usage Example"
nso_version: "6.7"
---
7.18.3.3.  Usage Example


   In this example, the device is informing client applications that it
   does not support the "daytime" service in the style of 
[RFC 867](https://www.rfc-editor.org/rfc/rfc867)
.

     deviation /base:system/base:daytime {
         deviate not-supported;
     }

   The following example sets a device-specific default value to a leaf
   that does not have a default value defined:

     deviation /base:system/base:user/base:type {
         deviate add {
             default "admin"; // new users are 'admin' by default
         }
     }

   In this example, the device limits the number of name servers to 3:

     deviation /base:system/base:name-server {
         deviate replace {
             max-elements 3;
         }
     }









[](https://www.rfc-editor.org/rfc/rfc6020)



   If the original definition is:

     container system {
         must "daytime or time";
         ...
     }

   a device might remove this must constraint by doing:

     deviation "/base:system" {
         deviate delete {
             must "daytime or time";
         }
     }


