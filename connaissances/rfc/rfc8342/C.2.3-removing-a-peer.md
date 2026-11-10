---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.2.3"
titre: "Removing a Peer"
pages: [39, 40]

---

<!-- page: 39 -->

# C.2.3. Removing a Peer

Changes to configuration may take time to percolate through the
various software components involved.  During this period, it is
imperative to continue to give an accurate view of the working of the
device.  <operational> will contain nodes for both the previous and
current configuration, as closely as possible tracking the current
operation of the device.

Consider the scenario where a client removes a BGP peer.  When a peer
is removed, the operational state will continue to reflect the
existence of that peer until the peer's resources are released,
including closing the peer's connection.  During this period, the
current data values will continue to be visible in <operational>,
with the "origin" attribute set to indicate the origin of the
original data.

<!-- page: 40 -->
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
      <state>closing</state>
    </peer>
  </bgp>

Once resources are released and the connection is closed, the peer's
data is removed from <operational>.
