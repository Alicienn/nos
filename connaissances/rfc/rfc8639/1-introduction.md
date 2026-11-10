---
source: "rfc8639.html"
version_doc: "rfc"
rfc: 8639
section: "1"
titre: "Introduction"
pages: [3, 4]

---

<!-- page: 3 -->

# 1. Introduction

This document defines a YANG data model and associated mechanisms
enabling subscriber-specific subscriptions to a publisher's event
streams.  This effectively enables a "subscribe, then publish"
capability where the customized information needs and access
permissions of each target receiver are understood by the publisher
before subscribed event records are marshaled and pushed.  The
receiver then gets a continuous, customized feed of
publisher-generated information.

<!-- page: 4 -->
While the functionality defined in this document is transport
agnostic, transports like the Network Configuration Protocol
(NETCONF) [RFC6241] or RESTCONF [RFC8040] can be used to configure or
dynamically signal subscriptions.  Bindings for subscribed event
record delivery for NETCONF and RESTCONF are defined in [RFC8640] and
[RESTCONF-Notif], respectively.

The YANG data model defined in this document conforms to the Network
Management Datastore Architecture defined in [RFC8342].
