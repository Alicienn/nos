---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.3"
titre: "Loading and Validating the Incoming Configuration"
pages: [108, 108]

---

<!-- page: 108 -->

# E.1.3. Loading and Validating the Incoming Configuration

If the :candidate capability is supported, the configuration can be
loaded onto the device without impacting the running system.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <edit-config>
      <target>
        <candidate/>
      </target>
      <config>
        <!-- place incoming configuration changes here -->
      </config>
    </edit-config>
  </rpc>

If the device supports the :validate:1.1 capability, it will by
default validate the incoming configuration when it is loaded into
the candidate.  To avoid this validation, pass the <test-option>
parameter with the value "set".  Full validation can be requested
with the <validate> operation.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <validate>
      <source>
        <candidate/>
      </source>
    </validate>
  </rpc>
