---
rfc: 6020
section: "4.2.2.2"
titre: "Leaf-List Nodes"
nso_version: "6.7"
---
4.2.2.2.  Leaf-List Nodes


   A leaf-list is a sequence of leaf nodes with exactly one value of a
   particular type per leaf.

   YANG Example:

     leaf-list domain-search {
         type string;
         description "List of domain names to search";
     }

   NETCONF XML Example:

     <domain-search>high.example.com</domain-search>
     <domain-search>low.example.com</domain-search>
     <domain-search>everywhere.example.com</domain-search>

   The "leaf-list" statement is covered in 
Section 7.7
.


