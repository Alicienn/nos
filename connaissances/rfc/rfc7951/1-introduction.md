---
source: "rfc7951.html"
version_doc: "rfc"
rfc: 7951
section: "1"
titre: "Introduction"
pages: [3, 3]

---

<!-- page: 3 -->

# 1. Introduction

The Network Configuration Protocol (NETCONF) [RFC6241] uses XML [XML]
for encoding data in its Content Layer.  Other management protocols
might want to use other encodings while still benefiting from using
YANG [RFC7950] as the data modeling language.

For example, the RESTCONF protocol [RESTCONF] supports two encodings:
XML (media type "application/yang.data+xml") and JavaScript Object
Notation (JSON) (media type "application/yang.data+json").

The specification of the YANG 1.1 data modeling language [RFC7950]
defines only XML encoding of data trees, i.e., configuration data,
state data, input/output parameters of Remote Procedure Call (RPC)
operations or actions, and notifications.  The aim of this document
is to define rules for encoding the same data as JSON text [RFC7159].
