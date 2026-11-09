---
rfc: 6020
section: "7.6.7"
titre: "NETCONF <edit-config> Operations"
nso_version: "6.7"
---
7.6.7.  NETCONF <edit-config> Operations


   When a NETCONF server processes an <edit-config> request, the
   elements of procedure for the leaf node are:










[](https://www.rfc-editor.org/rfc/rfc6020)



      If the operation is "merge" or "replace", the node is created if
      it does not exist, and its value is set to the value found in the
      XML RPC data.

      If the operation is "create", the node is created if it does not
      exist.  If the node already exists, a "data-exists" error is
      returned.

      If the operation is "delete", the node is deleted if it exists.
      If the node does not exist, a "data-missing" error is returned.


