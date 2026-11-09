---
rfc: 6020
section: "13.7"
titre: "Error Message for Data That Violates a mandatory choice Statement"
nso_version: "6.7"
---
13.7.  Error Message for Data That Violates a mandatory choice Statement


   If a NETCONF operation would result in configuration data where no
   nodes exists in a mandatory choice, the following error is returned:

     error-tag:      data-missing
     error-app-tag:  missing-choice
     error-path:     Path to the element with the missing choice.
     error-info:     <missing-choice>: Contains the name of the missing
                     mandatory choice.

                     The <missing-choice> element is in the YANG
                     namespace ("urn:ietf:params:xml:ns:yang:1").












[](https://www.rfc-editor.org/rfc/rfc6020)




