---
rfc: 6020
section: "13.5"
titre: "Error Message for Data That Violates a require-instance Statement"
nso_version: "6.7"
---
13.5.  Error Message for Data That Violates a require-instance Statement


   If a NETCONF operation would result in configuration data where a
   leaf of type "instance-identifier" marked with require-instance
   "true" refers to a non-existing instance, the following error is
   returned:

     error-tag:      data-missing
     error-app-tag:  instance-required
     error-path:     Path to the instance-identifier leaf.


