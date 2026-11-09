---
rfc: 6020
section: "7.11.2"
titre: "Usage Example"
nso_version: "6.7"
---
7.11.2.  Usage Example


     import ietf-inet-types {
         prefix "inet";
     }

     grouping endpoint {
         description "A reusable endpoint group.";
         leaf ip {
             type inet:ip-address;
         }
         leaf port {
             type inet:port-number;
         }
     }


