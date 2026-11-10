---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.2"
titre: "Checkpointing the Running Configuration"
pages: [107, 107]

---

<!-- page: 107 -->

# E.1.2. Checkpointing the Running Configuration

The running configuration can be saved into a local file as a
checkpoint before loading the new configuration.  If the update
fails, the configuration can be restored by reloading the checkpoint
file.

The checkpoint file can be created using the <copy-config> operation.

  <rpc message-id="101"
       xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
    <copy-config>
      <target>
        <url>file://checkpoint.conf</url>
      </target>
      <source>
        <running/>
      </source>
    </copy-config>
  </rpc>

To restore the checkpoint file, reverse the <source> and <target>
parameters.
