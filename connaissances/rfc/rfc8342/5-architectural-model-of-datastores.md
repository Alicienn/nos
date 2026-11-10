---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "5"
titre: "Architectural Model of Datastores"
pages: [11, 11]

---

<!-- page: 11 -->

# 5. Architectural Model of Datastores

Below is a new conceptual model of datastores, extending the original
model in order to reflect the experience gained with the original
model.

  +-------------+                 +-----------+
  | <candidate> |                 | <startup> |
  |  (ct, rw)   |<---+       +--->| (ct, rw)  |
  +-------------+    |       |    +-----------+
         |           |       |           |
         |         +-----------+         |
         +-------->| <running> |<--------+
                   | (ct, rw)  |
                   +-----------+
                         |
                         |        // configuration transformations,
                         |        // e.g., removal of nodes marked as
                         |        // "inactive", expansion of
                         |        // templates
                         v
                   +------------+
                   | <intended> | // subject to validation
                   | (ct, ro)   |
                   +------------+
                         |        // changes applied, subject to
                         |        // local factors, e.g., missing
                         |        // resources, delays
                         |
    dynamic              |   +-------- learned configuration
    configuration        |   +-------- system configuration
    datastores -----+    |   +-------- default configuration
                    |    |   |
                    v    v   v
                 +---------------+
                 | <operational> | <-- system state
                 | (ct + cf, ro) |
                 +---------------+

  ct = config true; cf = config false
  rw = read-write; ro = read-only
  boxes denote named datastores

                              Figure 2
