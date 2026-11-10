---
source: "rfc6243.txt"
version_doc: "rfc"
rfc: 6243
section: "A.2"
titre: "Example Data Set"
pages: [21, 22]

---

<!-- page: 21 -->

# A.2. Example Data Set

The following data element shows the conceptual contents of the
example server for the protocol operation examples in the next
section.  This includes all the configuration data nodes, non-
configuration data nodes, and default leafs.

    <data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
      <interfaces xmlns="http://example.com/ns/interfaces">
        <interface>
          <name>eth0</name>
          <mtu>8192</mtu>
          <status>up</status>
        </interface>
        <interface>
          <name>eth1</name>
          <mtu>1500</mtu>
          <status>up</status>
        </interface>
        <interface>
          <name>eth2</name>
          <mtu>9000</mtu>
          <status>not feeling so good</status>
        </interface>
        <interface>
          <name>eth3</name>

<!-- page: 22 -->
          <mtu>1500</mtu>
          <status>waking up</status>
        </interface>
      </interfaces>
    </data>

In this example, the 'mtu' field for each interface entry is set in
the following manner:

           +--------------+--------------+--------------+
           | name         | set by       | mtu          |
           +--------------+--------------+--------------+
           | eth0         | client       | 8192         |
           | eth1         | server       | 1500         |
           | eth2         | client       | 9000         |
           | eth3         | client       | 1500         |
           +--------------+--------------+--------------+
