---
rfc: 6020
section: "7.5.4.3"
titre: "Usage Example of must and error-message"
nso_version: "6.7"
---
7.5.4.3.  Usage Example of must and error-message


     container interface {
         leaf ifType {
             type enumeration {
                 enum ethernet;
                 enum atm;
             }
         }
         leaf ifMTU {
             type uint32;
         }
         must "ifType != 'ethernet' or " +
              "(ifType = 'ethernet' and ifMTU = 1500)" {
             error-message "An ethernet MTU must be 1500";
         }
         must "ifType != 'atm' or " +
              "(ifType = 'atm' and ifMTU <= 17966 and ifMTU >= 64)" {
             error-message "An atm MTU must be  64 .. 17966";
         }
     }












[](https://www.rfc-editor.org/rfc/rfc6020)




