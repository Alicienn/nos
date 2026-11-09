---
rfc: 6020
section: "13.4"
titre: "Error Message for Data That Violates a must Statement"
nso_version: "6.7"
---
13.4.  Error Message for Data That Violates a must Statement


   If a NETCONF operation would result in configuration data where the
   restrictions imposed by a "must" statement is violated the following
   error is returned, unless a specific "error-app-tag" substatement is
   present for the "must" statement.

     error-tag:      operation-failed
     error-app-tag:  must-violation


