---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.2.2.1"
titre: "<operational>"
pages: [38, 39]

---

<!-- page: 38 -->

# C.2.2.1. <operational>

The operational datastore will contain the fully expanded peer data,
including "config false" nodes.  In our example, this means that the
"state" node will appear.

In addition, <operational> will contain the "currently in use" values
for all nodes.  This means that local-as and peer-as will be
populated even if they are not given values in <intended>.  The value
of bgp/local-as will be used if bgp/peer/local-as is not provided;
bgp/peer-as and bgp/peer/peer-as will have the same relationship.  In

<!-- page: 39 -->
the operational view, this means that every peer will have values for
their local-as and peer-as, even if those values are not explicitly
configured but are provided by bgp/local-as and bgp/peer-as.

Each BGP peer has a TCP connection associated with it, using the
values of local-port and remote-port from <intended>.  If those
values are not supplied, the system will select values.  When the
connection is established, <operational> will contain the current
values for the local-port and remote-port nodes regardless of the
origin.  If the system has chosen the values, the "origin" attribute
will be set to "system".  Before the connection is established, one
or both of the nodes may not appear, since the system may not yet
have their values.

  <bgp xmlns:or="urn:ietf:params:xml:ns:yang:ietf-origin"
       or:origin="or:intended">
    <local-as>64501</local-as>
    <peer-as>64502</peer-as>
    <peer>
      <name>2001:db8::2:3</name>
      <local-as or:origin="or:default">64501</local-as>
      <peer-as or:origin="or:default">64502</peer-as>
      <local-port or:origin="or:system">60794</local-port>
      <remote-port or:origin="or:default">179</remote-port>
      <state>established</state>
    </peer>
  </bgp>
