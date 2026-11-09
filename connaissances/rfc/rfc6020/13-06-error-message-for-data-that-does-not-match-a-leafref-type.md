---
rfc: 6020
section: "13.6"
titre: "Error Message for Data That Does Not Match a leafref Type"
nso_version: "6.7"
---
13.6.  Error Message for Data That Does Not Match a leafref Type


   If a NETCONF operation would result in configuration data where a
   leaf of type "leafref" refers to a non-existing instance, the
   following error is returned:

     error-tag:      data-missing
     error-app-tag:  instance-required
     error-path:     Path to the leafref leaf.


