---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.7"
titre: "Releasing the Configuration Lock"
pages: [110, 110]

---

<!-- page: 110 -->

# E.1.7. Releasing the Configuration Lock

When the configuration update is complete, the lock must be released,
allowing other applications access to the configuration.

Use the <unlock> operation to release the configuration lock.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <unlock>
      <target>
        <running/>
      </target>
    </unlock>
  </rpc>

If the :candidate capability is supported, the candidate
configuration should be unlocked.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <unlock>
      <target>
        <candidate/>
      </target>
    </unlock>
  </rpc>
