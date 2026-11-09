---
rfc: 6243
section: "1"
titre: "1. Introduction"
nso_version: "6.7"
---

# 1. Introduction

   The NETCONF protocol [RFC6241] defines ways to read configuration and
   state data from a NETCONF server.  Part of the configuration data may
   not be set by the NETCONF client, but rather by a default value from
   the data model.  In many situations the NETCONF client has a priori
   knowledge about default data, so the NETCONF server does not need to
   send it to the client.  A priori knowledge can be obtained, e.g.,
   from a document formally describing the data models supported by the
   NETCONF server.

   It can be important for a client to know exactly how a server
   implementation will handle default data.  There are subtle
   differences in some protocol operations where the default-handling
   behavior of the server will affect the outcome of the operation.

## 1.1. Terminology

   The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
   "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this
   document are to be interpreted as described in [RFC2119].

   Data model schema:  A document or set of documents describing the
      data models supported by the NETCONF server.

   Management application:  A computer program running outside the
      NETCONF server that configures or supervises the NETCONF server.
      A management application can reach the device, e.g., via NETCONF,
      command line interface (CLI), or the Simple Network Management
      Protocol (SNMP).




Bierman & Lengyel            Standards Track                    [Page 3]


RFC 6243                      with-defaults                    June 2011


   Schema default data:  Data specified in the data model schema as
      default, that is, set or used by the device whenever the NETCONF
      client or other management application/user does not provide a
      specific value for the relevant data node.  Schema default data
      may or may not be stored as part of a configuration datastore,
      depending on the basic mode used by a particular server.

   Default data:  Conceptual data containing a default value.  Default
      data is not kept in a datastore.  Not all servers use the same
      criteria to decide if a data node is actually instantiated in a
      datastore.  If a data node is not present in a datastore, and a
      schema default definition is in use by the server instead, then it
      is considered to be a default data node.

   Default value:  A default value is a value for a data node instance
      that is conceptually in use by the server, when the data node
      instance does not exist.

   Explicitly set data:  Data that is set to any value by a NETCONF
      client or other management application by the way of an explicit
      management operation, including any data model schema default
      value.  Any value set by the NETCONF server that is not the schema
      defined default value is also considered explicitly set data.

   <with-defaults> retrieval:  Refers to a protocol operation that
      includes the <with-default> parameter to control the handling of
      default data.

   :with-defaults:  The shorthand notation for the with-defaults
      capability identifier.

   The following terms are defined in [RFC6241]:

   o  client

   o  datastore

   o  operation

   o  server

   The following term is defined in [RFC6020]:

   o  data node







Bierman & Lengyel            Standards Track                    [Page 4]


RFC 6243                      with-defaults                    June 2011


## 1.2. Default-Handling Behavior

   The default-handling behavior used by a server will impact NETCONF
   protocol operations in two ways:

   1.  Data retrieval: A server is normally allowed to exclude data
       nodes that it considers to contain the default value.  The actual
       nodes omitted depend on the default-handling behavior used by the
       server.

   2.  Create and delete operations: The <edit-config> 'operation'
       attribute can be used to create and/or delete specific data
       nodes.  These operations depend on whether or not the target node
       currently exists.  The server's default-handling behavior will
       determine whether or not the requested node currently exists in
       the configuration datastore.

## 1.3. Client Controlled Retrieval of Default Data

   A networking device may have a large number of default values.  Often
   the default values are specifically defined with a reasonable value,
   documented and well-known, so that the management user does not need
   to handle them.  For these reasons, it is quite common for networking
   devices to suppress the output of parameters having the default
   value.

   However, there are use-cases when a NETCONF client will need the
   default data from the server:

   o  The management application often needs a single, definitive, and
      complete set of configuration values that determine how the
      networking device works.

   o  Documentation about default values can be unreliable or
      unavailable.

   o  Some management applications might not have the capabilities to
      correctly parse and interpret formal data models.

   o  Human users might want to understand the received data without
      consultation of the documentation.

   In all these cases, the NETCONF client will need a mechanism to
   retrieve default data from a NETCONF server.

   This document defines a NETCONF protocol capability to identify the
   server's default-handling behavior, an XML
   [W3C.REC-xmlschema-0-20041028] attribute to identify default data,



Bierman & Lengyel            Standards Track                    [Page 5]


RFC 6243                      with-defaults                    June 2011


   and a YANG module extension to the NETCONF protocol that allows the
   NETCONF client to control whether default data is returned by the
   server.
