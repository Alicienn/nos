---
rfc: 7950
section: "15"
titre: "15. NETCONF Error Responses for YANG-Related Errors"
nso_version: "6.7"
---

# 15. NETCONF Error Responses for YANG-Related Errors

   A number of NETCONF error responses are defined for error cases
   related to the data model handling.  If the relevant YANG statement
   has an "error-app-tag" substatement, that overrides the default value
   specified below.

## 15.1. Error Message for Data That Violates a "unique" Statement

   If a NETCONF operation would result in configuration data where a
   "unique" constraint is invalidated, the following error MUST be
   returned:

     error-tag:      operation-failed
     error-app-tag:  data-not-unique
     error-info:     <non-unique>: Contains an instance identifier that
                     points to a leaf that invalidates the "unique"
                     constraint.  This element is present once for each
                     non-unique leaf.

                     The <non-unique> element is in the YANG
                     namespace ("urn:ietf:params:xml:ns:yang:1").

## 15.2. Error Message for Data That Violates a "max-elements" Statement

   If a NETCONF operation would result in configuration data where a
   list or a leaf-list would have too many entries, the following error
   MUST be returned:

     error-tag:      operation-failed
     error-app-tag:  too-many-elements

   This error is returned once, with the error-path identifying the list
   node, even if there is more than one extra child present.

## 15.3. Error Message for Data That Violates a "min-elements" Statement

   If a NETCONF operation would result in configuration data where a
   list or a leaf-list would have too few entries, the following error
   MUST be returned:

     error-tag:      operation-failed
     error-app-tag:  too-few-elements

   This error is returned once, with the error-path identifying the list
   node, even if there is more than one child missing.





Bjorklund                    Standards Track                  [Page 211]

RFC 7950                        YANG 1.1                     August 2016


## 15.4. Error Message for Data That Violates a "must" Statement

   If a NETCONF operation would result in configuration data where the
   restrictions imposed by a "must" statement are violated, the
   following error MUST be returned, unless a specific "error-app-tag"
   substatement is present for the "must" statement.

     error-tag:      operation-failed
     error-app-tag:  must-violation

## 15.5. Error Message for Data That Violates a "require-instance"
       Statement

   If a NETCONF operation would result in configuration data where a
   leaf of type "instance-identifier" or "leafref" marked with
   require-instance "true" refers to an instance that does not exist,
   the following error MUST be returned:

     error-tag:      data-missing
     error-app-tag:  instance-required
     error-path:     Path to the instance-identifier or leafref leaf.

## 15.6. Error Message for Data That Violates a Mandatory "choice"
       Statement

   If a NETCONF operation would result in configuration data where no
   nodes exists in a mandatory choice, the following error MUST be
   returned:

     error-tag:      data-missing
     error-app-tag:  missing-choice
     error-path:     Path to the element with the missing choice.
     error-info:     <missing-choice>: Contains the name of the missing
                     mandatory choice.

                     The <missing-choice> element is in the YANG
                     namespace ("urn:ietf:params:xml:ns:yang:1").

## 15.7. Error Message for the "insert" Operation

   If the "insert" and "key" or "value" attributes are used in an
   <edit-config> for a list or leaf-list node and the "key" or "value"
   refers to an instance that does not exist, the following error MUST
   be returned:

     error-tag:      bad-attribute
     error-app-tag:  missing-instance




Bjorklund                    Standards Track                  [Page 212]

RFC 7950                        YANG 1.1                     August 2016
