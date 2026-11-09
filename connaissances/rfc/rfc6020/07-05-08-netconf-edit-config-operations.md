---
rfc: 6020
section: "7.5.8"
titre: "NETCONF <edit-config> Operations"
nso_version: "6.7"
---
7.5.8.  NETCONF <edit-config> Operations


   Containers can be created, deleted, replaced, and modified through
   <edit-config>, by using the "operation" attribute (see 
[[RFC4741],
   Section 7.2](https://www.rfc-editor.org/rfc/rfc4741#section-7.2)
) in the container's XML element.

   If a container does not have a "presence" statement and the last
   child node is deleted, the NETCONF server MAY delete the container.










[](https://www.rfc-editor.org/rfc/rfc6020)



   When a NETCONF server processes an <edit-config> request, the
   elements of procedure for the container node are:

      If the operation is "merge" or "replace", the node is created if
      it does not exist.

      If the operation is "create", the node is created if it does not
      exist.  If the node already exists, a "data-exists" error is
      returned.

      If the operation is "delete", the node is deleted if it exists.
      If the node does not exist, a "data-missing" error is returned.


