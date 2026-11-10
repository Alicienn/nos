---
source: "rfc7895.txt"
version_doc: "rfc"
rfc: 7895
section: "2"
titre: "YANG Module Library"
pages: [4, 4]

---

<!-- page: 4 -->

# 2. YANG Module Library

The "ietf-yang-library" module provides information about the YANG
library used by a server.  This module is defined using YANG version
1, but it supports the description of YANG modules written in any
revision of YANG.

Following is the YANG Tree Diagram for the "ietf-yang-library"
module:

   +--ro modules-state
      +--ro module-set-id    string
      +--ro module* [name revision]
         +--ro name                yang:yang-identifier
         +--ro revision            union
         +--ro schema?             inet:uri
         +--ro namespace           inet:uri
         +--ro feature*            yang:yang-identifier
         +--ro deviation* [name revision]
         |  +--ro name        yang:yang-identifier
         |  +--ro revision    union
         +--ro conformance-type    enumeration
         +--ro submodule* [name revision]
            +--ro name        yang:yang-identifier
            +--ro revision    union
            +--ro schema?     inet:uri
