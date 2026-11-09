---
rfc: 6020
section: "13.3"
titre: "Error Message for Data That Violates a min-elements Statement"
nso_version: "6.7"
---
13.3.  Error Message for Data That Violates a min-elements Statement


   If a NETCONF operation would result in configuration data where a
   list or a leaf-list would have too few entries the following error is
   returned:

     error-tag:      operation-failed
     error-app-tag:  too-few-elements

   This error is returned once, with the error-path identifying the list
   node, even if there are more than one child missing.











[](https://www.rfc-editor.org/rfc/rfc6020)




