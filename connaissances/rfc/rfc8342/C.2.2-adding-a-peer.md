---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.2.2"
titre: "Adding a Peer"
pages: [38, 38]

---

<!-- page: 38 -->

# C.2.2. Adding a Peer

If the user configures a single BGP peer, then that peer will be
visible in both <running> and <intended>.  It may also appear in
<candidate> if the server supports the candidate configuration
datastore.  Retrieving the peer will return only the user-specified
values.

No time delay should exist between the appearance of the peer in
<running> and <intended>.

In this scenario, we've added the following to <running>:

  <bgp>
    <local-as>64501</local-as>
    <peer-as>64502</peer-as>
    <peer>
      <name>2001:db8::2:3</name>
    </peer>
  </bgp>
