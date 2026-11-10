---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "A.2"
titre: "Define Which Subset of YANG-Modeled Data Applies"
pages: [31, 31]

---

<!-- page: 31 -->

# A.2. Define Which Subset of YANG-Modeled Data Applies

By default, the data in a datastore is modeled by all YANG statements
in the available YANG modules.  However, it is possible to specify
criteria that YANG statements must satisfy in order to be present in
a datastore.  For instance, maybe only "config true" nodes, or
"config false" nodes that also have a specific YANG extension, are
present in the datastore.
