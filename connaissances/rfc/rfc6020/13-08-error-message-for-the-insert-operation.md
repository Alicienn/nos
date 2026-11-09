---
rfc: 6020
section: "13.8"
titre: "Error Message for the \"insert\" Operation"
nso_version: "6.7"
---
13.8.  Error Message for the "insert" Operation


   If the "insert" and "key" or "value" attributes are used in an
   <edit-config> for a list or leaf-list node, and the "key" or "value"
   refers to a non-existing instance, the following error is returned:

     error-tag:      bad-attribute
     error-app-tag:  missing-instance


