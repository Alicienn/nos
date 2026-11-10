---
source: "rfc7950_yang_1.1.html"
version_doc: "rfc"
rfc: 7950
section: "7"
titre: "YANG Statements"
pages: [55, 55]

---

<!-- page: 55 -->

# 7. YANG Statements

The following sections describe all of the YANG statements.

Note that even a statement that does not have any substatements
defined in YANG can have vendor-specific extensions as substatements.
For example, the "description" statement does not have any
substatements defined in YANG, but the following is legal:

  description "Some text." {
    ex:documentation-flag 5;
  }
