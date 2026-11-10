---
source: "rfc7950_yang_1.1.html"
version_doc: "rfc"
rfc: 7950
section: "1"
titre: "Introduction"
pages: [9, 9]

---

<!-- page: 9 -->

# 1. Introduction

YANG is a data modeling language originally designed to model
configuration and state data manipulated by the Network Configuration
Protocol (NETCONF), NETCONF Remote Procedure Calls, and NETCONF
notifications [RFC6241].  Since the publication of YANG version 1
[RFC6020], YANG has been used or proposed to be used for other
protocols (e.g., RESTCONF [RESTCONF] and the Constrained Application
Protocol (CoAP) Management Interface (CoMI) [CoMI]).  Further,
encodings other than XML have been proposed (e.g., JSON [RFC7951]).

This document describes the syntax and semantics of version 1.1 of
the YANG language.  It also describes how a data model defined in a
YANG module is encoded in the Extensible Markup Language (XML) [XML]
and how NETCONF operations are used to manipulate the data.  Other
protocols and encodings are possible but are out of scope for this
specification.

In terms of developing YANG data models, [YANG-Guidelines] provides
some guidelines and recommendations.

Note that this document does not obsolete RFC 6020 [RFC6020].
