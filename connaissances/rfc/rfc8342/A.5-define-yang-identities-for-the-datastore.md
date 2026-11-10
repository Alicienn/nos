---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "A.5"
titre: "Define YANG Identities for the Datastore"
pages: [32, 32]

---

<!-- page: 32 -->

# A.5. Define YANG Identities for the Datastore

The datastore must be defined with a YANG identity that uses the
"ds:datastore" identity, or one of its derived identities, as its
base.  This identity is necessary, so that the datastore can be
referenced in protocol operations (e.g., <get-data>).

The datastore may also be defined with an identity that uses the
"or:origin" identity, or one of its derived identities, as its base.
This identity is needed if the datastore interacts with
<operational>, so that data originating from the datastore can be
identified as such via the "origin" metadata attribute defined in
Section 7.

An example of these guidelines in use is provided in Appendix B.
