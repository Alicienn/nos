---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.2.1"
titre: "Datastores"
pages: [38, 38]

---

<!-- page: 38 -->

# C.2.1. Datastores

Each datastore represents differing views of these nodes.  <running>
will hold the configuration provided by the operator -- for example,
a single BGP peer.  <intended> will conceptually hold the data as
validated, after the removal of data not intended for validation and
after any local template mechanisms are performed.  <operational>
will show data from <intended> as well as any "config false" nodes.
