---
rfc: 8525
section: "2. Objectives"
titre: "Objectives"
nso_version: "6.7"
---


# 2. Objectives

The following information is needed by a client application (for each
YANG module in the library) to fully utilize the YANG data modeling
language:

o  name: The name of the YANG module.

o  revision: If defined in the YANG module or submodule, the revision
   is derived from the most recent revision statement within the
   module or submodule.

o  submodule list: The name and (if defined) revision of each
   submodule used by the module must be identified.

o  feature list: The name of each YANG feature supported by the
   server must be identified.

o  deviation list: The name of each YANG module with deviation
   statements affecting a given YANG module must be identified.

In addition, the following information is needed by a client
application for each datastore supported by a server:

o  identity: The YANG identity for the datastore.

o  schema: The schema (i.e., the set of modules) implemented by the
   datastore.

In order to select one out of several possible designs for the YANG
library data model, the following criteria were used:

1.  The information must be efficient for a client to consume.  Since
    the size of the YANG library can be quite large, it should be
    possible for clients to cache the YANG library information.

2.  A dynamic configuration datastore must be able to implement a
    module or feature that is not implemented in the conventional
    configuration datastores.

3.  It must be possible to not implement a module or feature in
    <operational>, even if it is implemented in some other datastore.
    This is required for transition purposes; a server that wants to
    implement <operational> should not have to implement all modules
    at once.

4.  A given module can only be implemented in one revision in all
    datastores.  If a module is implemented in more than one
    datastore, the same revision is implemented in all these
    datastores.

5.  Multiple revisions can be used for import, if import-by revision
    is used.

6.  It must be possible to use the YANG library by schema mount
    [RFC8528].
