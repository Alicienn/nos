---
rfc: 6020
section: "7.9.6"
titre: "NETCONF <edit-config> Operations"
nso_version: "6.7"
---
7.9.6.  NETCONF <edit-config> Operations


   Since only one of the choice's cases can be valid at any time, the
   creation of a node from one case implicitly deletes all nodes from
   all other cases.  If an <edit-config> operation creates a node from a
   case, the NETCONF server will delete any existing nodes that are
   defined in other cases inside the choice.


