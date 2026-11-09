---
rfc: 8342
section: "4. Background"
titre: "Background"
nso_version: "6.7"
---


# 4. Background

NETCONF [RFC6241] provides the following definitions:

o  datastore: A conceptual place to store and access information.  A
   datastore might be implemented, for example, using files, a
   database, flash memory locations, or combinations thereof.

o  configuration datastore: The datastore holding the complete set of
   configuration that is required to get a device from its initial
   default state into a desired operational state.

YANG 1.1 [RFC7950] provides the following refinements when NETCONF is
used with YANG (which is the usual case, but note that NETCONF was
defined before YANG existed):

o  datastore: When modeled with YANG, a datastore is realized as an
   instantiated data tree.

o  configuration datastore: When modeled with YANG, a configuration
   datastore is realized as an instantiated data tree with
   configuration.

[RFC6244] defined operational state data as follows:

o  Operational state data is a set of data that has been obtained by
   the system at runtime and influences the system's behavior similar
   to configuration data.  In contrast to configuration data,
   operational state is transient and modified by interactions with
   internal components or other systems via specialized protocols.

Section 4.3.3 of [RFC6244] discusses operational state and mentions,
among other things, the option to consider operational state as being
stored in another datastore.  Section 4.4 of [RFC6244] then concludes
that, at the time of its writing, modeling state as distinct leafs
and distinct branches is the recommended approach.

Implementation experience and requests from operators [OpState-Reqs]
[OpState-Modeling] indicate that the datastore model initially
designed for NETCONF and refined by YANG needs to be extended.  In
particular, the notion of intended configuration and applied
configuration has developed.
