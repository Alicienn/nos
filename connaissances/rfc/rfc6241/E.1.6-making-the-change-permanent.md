---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.6"
titre: "Making the Change Permanent"
pages: [109, 110]

---

<!-- page: 109 -->

# E.1.6. Making the Change Permanent

When the configuration change is in place and the application has
sufficient faith in the proper function of this change, the
application is expected to make the change permanent.

If the device supports the :startup capability, the current
configuration can be saved to the startup configuration by using the
startup configuration as the target of the <copy-config> operation.

<!-- page: 110 -->
  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <copy-config>
      <target>
        <startup/>
      </target>
      <source>
        <running/>
      </source>
    </copy-config>
  </rpc>

If the device supports the :candidate capability and a confirmed
commit was requested, the confirming commit must be sent before the
timeout expires.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <commit/>
  </rpc>
