---
rfc: 6020
section: "8.3.2"
titre: "NETCONF <edit-config> Processing"
nso_version: "6.7"
---
8.3.2.  NETCONF <edit-config> Processing


   After the incoming data is parsed, the NETCONF server performs the
   <edit-config> operation by applying the data to the configuration
   datastore.  During this processing, the following errors MUST be
   detected:

   o  Delete requests for non-existent data.

   o  Create requests for existent data.

   o  Insert requests with "before" or "after" parameters that do not
      exist.













[](https://www.rfc-editor.org/rfc/rfc6020)



   During <edit-config> processing:

   o  If the NETCONF operation creates data nodes under a "choice", any
      existing nodes from other "case" branches are deleted by the
      server.

   o  If the NETCONF operation modifies a data node such that any node's
      "when" expression becomes false, then the node with the "when"
      expression is deleted by the server.


