---
rfc: 6020
section: "4.2.2.1"
titre: "Leaf Nodes"
nso_version: "6.7"
---
4.2.2.1.  Leaf Nodes


   A leaf node contains simple data like an integer or a string.  It has
   exactly one value of a particular type and no child nodes.

   YANG Example:

       leaf host-name {
           type string;
           description "Hostname for this system";
       }









[](https://www.rfc-editor.org/rfc/rfc6020)



   NETCONF XML Example:

       <host-name>my.example.com</host-name>

   The "leaf" statement is covered in 
Section 7.6
.


