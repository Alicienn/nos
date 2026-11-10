---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "1"
titre: "Introduction"
pages: [3, 3]

---

<!-- page: 3 -->

# 1. Introduction

This document provides an architectural framework for datastores as
they are used by network management protocols such as the Network
Configuration Protocol (NETCONF) [RFC6241], RESTCONF [RFC8040], and
the YANG data modeling language [RFC7950].  Datastores are a
fundamental concept binding network management data models to network
management protocols.  Agreement on a common architectural model of
datastores ensures that data models can be written in a way that is
network management protocol agnostic.  This architectural framework
identifies a set of conceptual datastores, but it does not mandate
that all network management protocols expose all these conceptual
datastores.  This architecture is agnostic with regard to the
encoding used by network management protocols.

This document updates RFC 7950 by refining the definition of the
accessible tree for some XML Path Language (XPath) context (see
Section 6.1) and the invocation context of operations (see
Section 6.2).

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all
capitals, as shown here.
