---
rfc: 6020
section: "4.2.2.3"
titre: "Container Nodes"
nso_version: "6.7"
---
4.2.2.3.  Container Nodes


   A container node is used to group related nodes in a subtree.  A
   container has only child nodes and no value.  A container may contain
   any number of child nodes of any type (including leafs, lists,
   containers, and leaf-lists).

   YANG Example:

     container system {
         container login {
             leaf message {
                 type string;
                 description
                     "Message given at start of login session";
             }
         }
     }












[](https://www.rfc-editor.org/rfc/rfc6020)



   NETCONF XML Example:

     <system>
       <login>
         <message>Good morning</message>
       </login>
     </system>

   The "container" statement is covered in 
Section 7.5
.


