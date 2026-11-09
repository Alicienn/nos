---
rfc: 6020
section: "3.1"
titre: "Mandatory Nodes"
nso_version: "6.7"
---
3.1.  Mandatory Nodes


   A mandatory node is one of:

   o  A leaf, choice, or anyxml node with a "mandatory" statement with
      the value "true".

   o  A list or leaf-list node with a "min-elements" statement with a
      value greater than zero.








[](https://www.rfc-editor.org/rfc/rfc6020)



   o  A container node without a "presence" statement, which has at
      least one mandatory node as a child.


