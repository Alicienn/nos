---
source: "rfc8525.html"
version_doc: "rfc"
rfc: 8525
section: "A"
titre: "Summary of Changes from RFC 7895"
pages: [25, 25]

---

<!-- page: 25 -->

# Appendix A. Summary of Changes from RFC 7895

This document changes [RFC7895] in the following ways:

o  Renamed document title from "YANG Module Library" to "YANG
   Library".

o  Added a new top-level "/yang-library" container to hold the entire
   YANG library providing information about module sets, schemas, and
   datastores.

o  Refactored the "/modules-state" container into a new
   "/yang-library/module-set" list.

o  Added a new "/yang-library/schema" list and a new "/yang-library/
   datastore" list.

o  Added a set of new groupings as replacements for the deprecated
   groupings.

o  Added a "yang-library-update" notification as a replacement for
   the deprecated "yang-library-change" notification.

o  Deprecated the "/modules-state" tree.

o  Deprecated the "/module-list" grouping.

o  Deprecated the "/yang-library-change" notification.
