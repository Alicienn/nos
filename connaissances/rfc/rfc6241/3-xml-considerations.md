---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "3"
titre: "XML Considerations"
pages: [13, 13]

---

<!-- page: 13 -->

# 3. XML Considerations

XML serves as the encoding format for NETCONF, allowing complex
hierarchical data to be expressed in a text format that can be read,
saved, and manipulated with both traditional text tools and tools
specific to XML.

All NETCONF messages MUST be well-formed XML, encoded in UTF-8
[RFC3629].  If a peer receives an <rpc> message that is not well-
formed XML or not encoded in UTF-8, it SHOULD reply with a
"malformed-message" error.  If a reply cannot be sent for any reason,
the server MUST terminate the session.

A NETCONF message MAY begin with an XML declaration (see Section 2.8
of [W3C.REC-xml-20001006]).

This section discusses a small number of XML-related considerations
pertaining to NETCONF.
