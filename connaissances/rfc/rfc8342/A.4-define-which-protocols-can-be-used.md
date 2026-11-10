---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "A.4"
titre: "Define Which Protocols Can Be Used"
pages: [31, 31]

---

<!-- page: 31 -->

# A.4. Define Which Protocols Can Be Used

By default, it is assumed that both the NETCONF and RESTCONF
protocols can be used to interact with a datastore.  However, it may
be that only a specific protocol can be used (e.g., Forwarding and
Control Element Separation (ForCES)) or that a subset of all protocol
operations or capabilities are available (e.g., no locking or no
XPath-based filtering).
