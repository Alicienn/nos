---
source: "rfc6022.txt"
version_doc: "rfc"
rfc: 6022
section: "1"
titre: "Introduction"
pages: [3, 3]

---

<!-- page: 3 -->

# 1. Introduction

This document defines a YANG [RFC6020] model to be used to monitor
the NETCONF protocol.  It provides information about NETCONF sessions
and supported schema as defined in [RFC4741].

Considerations such as different schema formats, feature optionality,
and access controls can all impact the applicability and level of
detail the NETCONF server sends to a client during session setup.
The methods defined in this document address the need for further
means to query and retrieve schema and NETCONF state information from
a NETCONF server.  These are provided to complement existing base
NETCONF capabilities and operations and in no way affect existing
behaviour.

A new <get-schema> operation is also defined to support explicit
schema retrieval via NETCONF.
