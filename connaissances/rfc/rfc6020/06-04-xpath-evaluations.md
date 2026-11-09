---
rfc: 6020
section: "6.4"
titre: "XPath Evaluations"
nso_version: "6.7"
---
6.4.  XPath Evaluations


   YANG relies on XML Path Language (XPath) 1.0 [
XPATH
] as a notation
   for specifying many inter-node references and dependencies.  NETCONF
   clients and servers are not required to implement an XPath
   interpreter, but MUST ensure that the requirements encoded in the
   data model are enforced.  The manner of enforcement is an
   implementation decision.  The XPath expressions MUST be syntactically
   correct, and all prefixes used MUST be present in the XPath context
   (see 
Section 6.4.1
).  An implementation may choose to implement them
   by hand, rather than using the XPath expression directly.

   The data model used in the XPath expressions is the same as that used
   in XPath 1.0 [
XPATH
], with the same extension for root node children
   as used by XSLT 1.0 [
XSLT
] (
Section 3.1
).  Specifically, it means
   that the root node may have any number of element nodes as its
   children.


