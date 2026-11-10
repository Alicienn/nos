---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.1"
titre: "Acquiring the Configuration Lock"
pages: [106, 107]

---

<!-- page: 106 -->

# E.1.1. Acquiring the Configuration Lock

A lock should be acquired to prevent simultaneous updates from
multiple sources.  If multiple sources are affecting the device, the
application is hampered in both testing of its change to the
configuration and in recovery if the update fails.  Acquiring a
short-lived lock is a simple defense to prevent other parties from
introducing unrelated changes.

The lock can be acquired using the <lock> operation.

<!-- page: 107 -->
  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <lock>
      <target>
        <running/>
      </target>
    </lock>
  </rpc>

If the :candidate capability is supported, the candidate
configuration should be locked.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <lock>
      <target>
        <candidate/>
      </target>
    </lock>
  </rpc>
