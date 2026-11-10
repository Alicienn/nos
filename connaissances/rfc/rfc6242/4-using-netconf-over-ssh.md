---
source: "rfc6242.html"
version_doc: "rfc"
rfc: 6242
section: "4"
titre: "Using NETCONF over SSH"
pages: [4, 4]

---

<!-- page: 4 -->

# 4. Using NETCONF over SSH

A NETCONF over SSH session consists of a NETCONF client and NETCONF
server exchanging complete XML documents.  Once the session has been
established and capabilities have been exchanged, the NETCONF client
will send complete XML documents containing <rpc> elements to the
server, and the NETCONF server will respond with complete XML
documents containing <rpc-reply> elements.
