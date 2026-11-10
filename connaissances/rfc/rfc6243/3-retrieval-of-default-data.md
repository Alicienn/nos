---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "3"
titre: "Retrieval of Default Data"
pages: [9, 9]

---

<!-- page: 9 -->

# 3. Retrieval of Default Data

This document defines a new parameter, called <with-defaults>, which
can be added to specific NETCONF operation request messages to
control how retrieval of default data is treated by the server.

A server that implements this specification MUST accept the
<with-defaults> parameter containing the enumeration for any of the
default-handling modes it supports.  The <with-defaults> parameter
contains one of the four enumerations defined in this section.
