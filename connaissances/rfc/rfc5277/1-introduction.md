---
source: "rfc5277.txt"
version_doc: "rfc"
rfc: 5277
section: "1"
titre: "Introduction"
pages: [3, 3]

---

<!-- page: 3 -->

# 1. Introduction

[NETCONF] can be conceptually partitioned into four layers:

     Layer                            Example
 +-------------+      +-------------------------------------------+
 |   Content   |      |     Configuration data                    |
 +-------------+      +-------------------------------------------+
           |                           |
 +-------------+      +-------------------------------------------+
 | Operations  |      |<get-config>, <edit-config>, <notification>|
 +-------------+      +-------------------------------------------+
           |                           |                    |
 +-------------+      +-----------------------------+       |
 |     RPC     |      |    <rpc>, <rpc-reply>       |       |
 +-------------+      +-----------------------------+       |
           |                           |                    |
 +-------------+      +-------------------------------------------+
 |  Transport  |      |   BEEP, SSH, SSL, console                 |
 |  Protocol   |      |                                           |
 +-------------+      +-------------------------------------------+

                              Figure 1

This document defines mechanisms that provide an asynchronous message
notification delivery service for the [NETCONF] protocol.  This is an
optional capability built on top of the base NETCONF definition.
This memo defines the capabilities and operations necessary to
support this service.
