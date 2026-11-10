---
source: "rfc8341.html"
version_doc: "rfc"
rfc: 8341
section: "1"
titre: "Introduction"
pages: [4, 4]

---

<!-- page: 4 -->

# 1. Introduction

The Network Configuration Protocol (NETCONF) and the RESTCONF
protocol do not provide any standard mechanisms to restrict the
protocol operations and content that each user is authorized to
access.

There is a need for interoperable management of the controlled access
to administrator-selected portions of the available NETCONF or
RESTCONF content within a particular server.

This document addresses access control mechanisms for the Operations
and Content layers of NETCONF, as defined in [RFC6241]; and RESTCONF,
as defined in [RFC8040].  It contains three main sections:

1.  Access Control Design Objectives

2.  NETCONF Access Control Model (NACM)

3.  YANG Data Model (ietf-netconf-acm.yang)

YANG version 1.1 [RFC7950] adds two new constructs that need special
access control handling.  The "action" statement is similar to the
"rpc" statement, except that it is located within a data node.  The
"notification" statement can also be located within a data node.
