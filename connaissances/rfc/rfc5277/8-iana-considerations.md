---
source: "rfc5277.txt"
version_doc: "rfc"
rfc: 5277
section: "8"
titre: "IANA Considerations"
pages: [32, 33]

---

<!-- page: 32 -->

# 8. IANA Considerations

This document registers three URIs for the NETCONF XML namespace in
the IETF XML registry [RFC3688].

Following the format in RFC 3688, IANA has made the following
registration.  Note that the capability URNs are also compliant to
section 10.3 of [NETCONF].

+--------------------+----------------------------------------------+
| Index              | Capability Identifier                        |
+--------------------+----------------------------------------------+
| :notification      | urn:ietf:params:netconf:capability:          |
|                    | notification:1.0                             |
|                    |                                              |
| :interleave        | urn:ietf:params:netconf:capability:          |
|                    | interleave:1.0                               |
+--------------------+----------------------------------------------+

<!-- page: 33 -->
URI: urn:ietf:params:xml:ns:netmod:notification

URI: urn:ietf:params:xml:ns:netconf:notification:1.0

Registrant Contact: The IESG.

XML: N/A, the requested URI is an XML namespace.

In addition, IANA registered the XML Schema defined in Section 4.
