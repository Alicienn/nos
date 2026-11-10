---
source: "rfc7951.html"
version_doc: "rfc"
rfc: 7951
section: "7"
titre: "I-JSON Compliance"
pages: [15, 15]

---

<!-- page: 15 -->

# 7. I-JSON Compliance

I-JSON [RFC7493] is a restricted profile of JSON that guarantees
maximum interoperability for protocols that use JSON in their
messages, no matter what JSON encoders/decoders are used in protocol
implementations.  The encoding defined in this document therefore
observes the I-JSON requirements and recommendations as closely as
possible.

In particular, the following properties are guaranteed:

o  Character encoding is UTF-8.

o  Member names within the same JSON object are always unique.

o  The order of JSON object members is never relied upon.

o  Numbers of any type supported by YANG can be exchanged reliably.
   See Section 6.1 for details.

The JSON encoding defined in this document deviates from I-JSON only
in the representation of the "binary" type.  In order to remain
compatible with XML encoding, the base64 encoding scheme is used
(Section 6.6), whilst I-JSON recommends base64url instead.
