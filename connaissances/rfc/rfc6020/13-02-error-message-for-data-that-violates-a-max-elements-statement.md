---
rfc: 6020
section: "13.2"
titre: "Error Message for Data That Violates a max-elements Statement"
nso_version: "6.7"
---
13.2.  Error Message for Data That Violates a max-elements Statement


   If a NETCONF operation would result in configuration data where a
   list or a leaf-list would have too many entries the following error
   is returned:

     error-tag:      operation-failed
     error-app-tag:  too-many-elements

   This error is returned once, with the error-path identifying the list
   node, even if there are more than one extra child present.


