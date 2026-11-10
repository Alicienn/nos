---
source: "rfc6022.txt"
version_doc: "rfc"
rfc: 6022
section: "2"
titre: "Data Model to Monitor NETCONF"
pages: [3, 3]

---

<!-- page: 3 -->

# 2. Data Model to Monitor NETCONF

The NETCONF monitoring data model defined in this document provides
operational information on the NETCONF server.  This includes details
specific to the NETCONF protocol (e.g., protocol-specific counters
such as 'in-sessions') as well as data related to schema retrieval
(e.g., schema list).

A server that implements the data model defined in this document
("urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring") MUST
advertise the capability URI as described in [RFC6020].

This section presents an overview of the monitoring data model.  For
detailed descriptions, refer to the normative YANG module provided in
this document (see Section 5).
