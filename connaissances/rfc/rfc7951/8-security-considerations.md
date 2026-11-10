---
source: "rfc7951.html"
version_doc: "rfc"
rfc: 7951
section: "8"
titre: "Security Considerations"
pages: [16, 16]

---

<!-- page: 16 -->

# 8. Security Considerations

This document defines an alternative encoding for data modeled in the
YANG data modeling language.  As such, it doesn't contribute any new
security issues beyond those discussed in Section 17 of [RFC7950].

This document defines no mechanisms for signing and encrypting data
modeled with YANG.  Under normal circumstances, data security and
integrity are guaranteed by the management protocol in use, such as
NETCONF [RFC6241] or RESTCONF [RESTCONF].  If this is not the case,
external mechanisms, such as Public-Key Cryptography Standards (PKCS)
#7 [RFC2315] or JSON Object Signing and Encryption (JOSE) [RFC7515]
[RFC7516], need to be considered.

JSON processing is rather different from XML, and JSON parsers may
thus suffer from different types of vulnerabilities than their XML
counterparts.  To minimize these new security risks, software on the
receiving side SHOULD reject all messages that do not comply with the
rules of this document and reply with an appropriate error message to
the sender.
