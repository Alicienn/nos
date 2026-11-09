---
rfc: 8525
section: "3. YANG Library Data Model"
titre: "YANG Library Data Model"
nso_version: "6.7"
---


# 3. YANG Library Data Model

The "ietf-yang-library" YANG module provides information about the
modules, submodules, datastores, and datastore schemas supported by a
server.  All data nodes in the "ietf-yang-library" module are "config
false" and thus only accessible in the operational state datastore.

+-----------+
| datastore |
+-----------+
     |
     | has a
     V
+-----------+            +--------+                +------------+
| datastore |  union of  | module |  consists of   | modules +  |
|  schema   |----------->|  set   |--------------->| submodules |
+-----------+            +--------+                +------------+

                              Figure 1

The conceptual model of the YANG library is depicted in Figure 1.
Following the NMDA, every datastore has an associated datastore
schema.  A datastore schema is a union of module sets, and every
module set is a collection of modules and submodules, including the
modules and submodules used for imports.  Note that multiple
datastores may refer to the same datastore schema.  Furthermore, it
is possible for individual datastore schemas to share module sets.  A
common use case is the operational state datastore schema, which is a
superset of the schema used by conventional configuration datastores.

Below is the YANG tree diagram for the "ietf-yang-library" module,
excluding the deprecated "/modules-state" tree:

module: ietf-yang-library
  +--ro yang-library
     +--ro module-set* [name]
     |  +--ro name                  string
     |  +--ro module* [name]
     |  |  +--ro name         yang:yang-identifier
     |  |  +--ro revision?    revision-identifier
     |  |  +--ro namespace    inet:uri
     |  |  +--ro location*    inet:uri
     |  |  +--ro submodule* [name]
     |  |  |  +--ro name        yang:yang-identifier
     |  |  |  +--ro revision?   revision-identifier
     |  |  |  +--ro location*   inet:uri
     |  |  +--ro feature*     yang:yang-identifier
     |  |  +--ro deviation*   -> ../../module/name
     |  +--ro import-only-module* [name revision]
     |     +--ro name         yang:yang-identifier
     |     +--ro revision     union
     |     +--ro namespace    inet:uri
     |     +--ro location*    inet:uri
     |     +--ro submodule* [name]
     |        +--ro name        yang:yang-identifier
     |        +--ro revision?   revision-identifier
     |        +--ro location*   inet:uri
     +--ro schema* [name]
     |  +--ro name          string
     |  +--ro module-set*   -> ../../module-set/name
     +--ro datastore* [name]
     |  +--ro name      ds:datastore-ref
     |  +--ro schema    -> ../../schema/name
     +--ro content-id    string

  notifications:
    +---n yang-library-update
       +--ro content-id    -> /yang-library/content-id

The "/yang-library" container holds the entire YANG library.  The
container has the following child nodes:

o  The "/yang-library/module-set" contains entries representing
   module sets.  The list "/yang-library/module-set/module"
   enumerates the modules that belong to the module set.  A module is
   listed together with its submodules (if any), a set of features,
   and any deviation modules.  The list "/yang-library/module-set/
   import-only-module" lists all modules (and their submodules) used
   only for imports.  The assignment of a module to a module set is

   at the server's discretion.  This revision of the YANG library
   attaches no semantics as to which module set a module is listed
   in.

o  The "/yang-library/schema" list contains an entry for each
   datastore schema supported by the server.  All conventional
   configuration datastores use the same "schema" list entry.  A
   dynamic configuration datastore may use a different datastore
   schema from the conventional configuration datastores and hence
   may require a separate "schema" entry.  A "schema" entry has a
   leaf-list of references to entries in the "module-set" list.  The
   schema consists of the union of all modules in all referenced
   module sets.

o  The "/yang-library/datastore" list contains one entry for each
   datastore supported by the server, and it identifies the datastore
   schema associated with a datastore via a reference to an entry in
   the "schema" list.  Each supported conventional configuration
   datastore has a separate entry, pointing to the same "schema" list
   element.

o  The "/yang-library/content-id" leaf contains the YANG library
   content identifier, which is an implementation-specific identifier
   representing the current information in the YANG library on a
   specific server.  The value of this leaf MUST change whenever the
   information in the YANG library changes.  There is no requirement
   that the same information always result in the same "content-id"
   value.  This leaf allows a client to fetch all schema information
   once, cache it, and only refetch it if the value of this leaf has
   been changed.  If the value of this leaf changes, the server also
   generates a "yang-library-update" notification.

Note that for a NETCONF server implementing the NETCONF extensions to
support the NMDA [RFC8526], a change of the YANG library content
identifier results in a new value for the :yang-library:1.1
capability defined in [RFC8526].  Thus, if such a server implements
NETCONF notifications [RFC5277] and the "netconf-capability-change"
notification [RFC6470], a "netconf-capability-change" notification is
generated whenever the YANG library content identifier changes.
