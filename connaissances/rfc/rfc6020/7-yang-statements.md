---
source: "rfc6020.html"
version_doc: "rfc"
rfc: 6020
section: "7"
titre: "YANG Statements"
pages: [39, 39]

---

<!-- page: 39 -->

# 7. YANG Statements

The following sections describe all of the YANG statements.

Note that even a statement that does not have any substatements
defined in YANG can have vendor-specific extensions as substatements.
For example, the "description" statement does not have any
substatements defined in YANG, but the following is legal:

  description "some text" {
      acme:documentation-flag 5;
  }
