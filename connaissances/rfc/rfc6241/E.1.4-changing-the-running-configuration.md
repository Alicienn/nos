---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.4"
titre: "Changing the Running Configuration"
pages: [108, 109]

---

<!-- page: 108 -->

# E.1.4. Changing the Running Configuration

When the incoming configuration has been safely loaded onto the
device and validated, it is ready to impact the running system.

If the device supports the :candidate capability, use the <commit>
operation to set the running configuration to the candidate
configuration.  Use the <confirmed> parameter to allow automatic
reversion to the original configuration if connectivity to the device
fails.

<!-- page: 109 -->
  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <commit>
      <confirmed/>
      <confirm-timeout>120</confirm-timeout>
    </commit>
  </rpc>

If the candidate is not supported by the device, the incoming
configuration change is loaded directly into running.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <edit-config>
      <target>
        <running/>
      </target>
      <config>
        <!-- place incoming configuration changes here -->
      </config>
    </edit-config>
  </rpc>
