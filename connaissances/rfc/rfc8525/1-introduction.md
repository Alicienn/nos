---
rfc: 8525
section: "1. Introduction"
titre: "Introduction"
nso_version: "6.7"
---


# 1. Introduction

There is a need for a standard mechanism to expose which YANG modules
[RFC7950], datastores [RFC8342], and datastore schemas [RFC8342] are
in use by a network management server.

This document defines the YANG module "ietf-yang-library" that
provides this information.  This version of the YANG library is
compatible with the Network Management Datastore Architecture (NMDA)
[RFC8342].  The previous version of the YANG library, defined in
[RFC7895], is not compatible with the NMDA since it assumes that all
datastores have exactly the same schema.  This is not necessarily
true in the NMDA since dynamic configuration datastores may have
their own datastore schema.  Furthermore, the operational state
datastore may support non-configurable YANG modules in addition to
the YANG modules supported by conventional configuration datastores.

The old YANG library definitions have been retained (for backwards-
compatibility reasons), but the definitions have been marked as
deprecated.  For backwards compatibility, an NMDA-supporting server
SHOULD populate the deprecated "/modules-state" tree in a backwards-
compatible manner.  The new "/yang-library" tree will be ignored by
legacy clients but will provide all the data needed for NMDA-aware
clients (which will ignore the "/modules-state" tree).  The
recommended approach to populate "/modules-state" is to report the
YANG modules with "config true" data nodes that are configurable via
conventional configuration datastores and the YANG modules with
"config false" data nodes that are returned via a Network
Configuration Protocol (NETCONF) <get> operation or equivalent.

The YANG library information can be different on every server, and it
can change at runtime or across a server reboot.  If a server
implements multiple network management protocols to access the
server's datastores, then each such protocol may have its own
conceptual instantiation of the YANG library.

If a large number of YANG modules are utilized by a server, then the
YANG library contents can be relatively large.  Since the YANG
library contents change very infrequently, it is important that
clients be able to cache the YANG library contents and easily
identify whether their cache is out of date.
