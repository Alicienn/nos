---
rfc: 8342
section: "3. Terminology"
titre: "Terminology"
nso_version: "6.7"
---


# 3. Terminology

This document defines the following terminology.  Some of the terms
are revised definitions of terms originally defined in [RFC6241] and
[RFC7950] (see also Section 4).  The revised definitions are
semantically equivalent to the definitions found in [RFC6241] and
[RFC7950].  It is expected that the revised definitions provided in
this section will replace the definitions in [RFC6241] and [RFC7950]
when these documents are revised.

o  datastore: A conceptual place to store and access information.  A
   datastore might be implemented, for example, using files, a
   database, flash memory locations, or combinations thereof.  A
   datastore maps to an instantiated YANG data tree.

o  schema node: A node in the schema tree.  The formal definition is
   provided in RFC 7950.

o  datastore schema: The combined set of schema nodes for all modules
   supported by a particular datastore, taking into consideration any
   deviations and enabled features for that datastore.

o  configuration: Data that is required to get a device from its
   initial default state into a desired operational state.  This data
   is modeled in YANG using "config true" nodes.  Configuration can
   originate from different sources.

o  configuration datastore: A datastore holding configuration.

o  running configuration datastore: A configuration datastore holding
   the current configuration of the device.  It may include
   configuration that requires further transformations before it can
   be applied.  This datastore is referred to as "<running>".

o  candidate configuration datastore: A configuration datastore that
   can be manipulated without impacting the device's running
   configuration datastore and that can be committed to the running
   configuration datastore.  This datastore is referred to as
   "<candidate>".

o  startup configuration datastore: A configuration datastore holding
   the configuration loaded by the device into the running
   configuration datastore when it boots.  This datastore is referred
   to as "<startup>".

o  intended configuration: Configuration that is intended to be used
   by the device.  It represents the configuration after all
   configuration transformations to <running> have been performed and
   is the configuration that the system attempts to apply.

o  intended configuration datastore: A configuration datastore
   holding the complete intended configuration of the device.  This
   datastore is referred to as "<intended>".

o  configuration transformation: The addition, modification, or
   removal of configuration between the <running> and <intended>
   datastores.  Examples of configuration transformations include the
   removal of inactive configuration and the configuration produced
   through the expansion of templates.

o  conventional configuration datastore: One of the following set of
   configuration datastores: <running>, <startup>, <candidate>, and
   <intended>.  These datastores share a common datastore schema, and
   protocol operations allow copying data between these datastores.
   The term "conventional" is chosen as a generic umbrella term for
   these datastores.

o  conventional configuration: Configuration that is stored in any of
   the conventional configuration datastores.

o  dynamic configuration datastore: A configuration datastore holding
   configuration obtained dynamically during the operation of a
   device through interaction with other systems, rather than through
   one of the conventional configuration datastores.

o  dynamic configuration: Configuration obtained via a dynamic
   configuration datastore.

o  learned configuration: Configuration that has been learned via
   protocol interactions with other systems and that is neither
   conventional nor dynamic configuration.

o  system configuration: Configuration that is supplied by the device
   itself.

o  default configuration: Configuration that is not explicitly
   provided but for which a value defined in the data model is used.

o  applied configuration: Configuration that is actively in use by a
   device.  Applied configuration originates from conventional,
   dynamic, learned, system, and default configuration.

o  system state: The additional data on a system that is not
   configuration, such as read-only status information and collected
   statistics.  System state is transient and modified by
   interactions with internal components or other systems.  System
   state is modeled in YANG using "config false" nodes.

o  operational state: The combination of applied configuration and
   system state.

o  operational state datastore: A datastore holding the complete
   operational state of the device.  This datastore is referred to as
   "<operational>".

o  origin: A metadata annotation indicating the origin of a
   data item.

o  remnant configuration: Configuration that remains part of the
   applied configuration for a period of time after it has been
   removed from the intended configuration or dynamic configuration.
   The time period may be minimal or may last until all resources
   used by the newly deleted configuration (e.g., network
   connections, memory allocations, file handles) have been
   deallocated.

The following additional terms are not datastore specific, but they
are commonly used and are thus defined here as well:

o  client: An entity that can access YANG-defined data on a server,
   over some network management protocol.

o  server: An entity that provides access to YANG-defined data to a
   client, over some network management protocol.

o  notification: A server-initiated message indicating that a certain
   event has been recognized by the server.

o  remote procedure call: An operation that can be invoked by a
   client on a server.
