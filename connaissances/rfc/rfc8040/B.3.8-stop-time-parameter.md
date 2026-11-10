---
source: "rfc8040_restconf.html"
version_doc: "rfc"
rfc: 8040
section: "B.3.8"
titre: "\"stop-time\" Parameter"
pages: [135, 135]

---

<!-- page: 135 -->

# B.3.8. "stop-time" Parameter

The following URI shows an example of the "stop-time" query
parameter:

   // start-time = 2014-10-25T10:02:00Z
   // stop-time = 2014-10-25T12:31:00Z
   GET /mystreams/NETCONF?start-time=2014-10-25T10%3A02%3A00Z\
      &stop-time=2014-10-25T12%3A31%3A00Z
