---
rfc: 6020
section: "13.1"
titre: "Error Message for Data That Violates a unique Statement"
nso_version: "6.7"
---
13.1.  Error Message for Data That Violates a unique Statement


   If a NETCONF operation would result in configuration data where a
   unique constraint is invalidated, the following error is returned:

     error-tag:      operation-failed
     error-app-tag:  data-not-unique
     error-info:     <non-unique>: Contains an instance identifier that
                     points to a leaf that invalidates the unique
                     constraint. This element is present once for each
                     non-unique leaf.

                     The <non-unique> element is in the YANG
                     namespace ("urn:ietf:params:xml:ns:yang:1").


