---
source: "rfc8342.html"
version_doc: "rfc"
rfc: 8342
section: "C.3.1"
titre: "Pre-provisioned Interfaces"
pages: [41, 41]

---

<!-- page: 41 -->

# C.3.1. Pre-provisioned Interfaces

One common issue in networking devices is the support of Field
Replaceable Units (FRUs) that can be inserted and removed from the
device without requiring a reboot or interfering with normal
operation.  These FRUs are typically interface cards, and the devices
support pre-provisioning of these interfaces.

If a client creates an interface "et-0/0/0" but the interface does
not physically exist at this point, then <intended> might contain the
following:

  <interfaces>
    <interface>
      <name>et-0/0/0</name>
      <description>Test interface</description>
    </interface>
  </interfaces>

Since the interface does not exist, this data does not appear in
<operational>.

When a FRU containing this interface is inserted, the system will
detect it and process the associated configuration.  <operational>
will contain the data from <intended>, as well as nodes added by the
system, such as the current value of the interface's MTU.

  <interfaces xmlns:or="urn:ietf:params:xml:ns:yang:ietf-origin"
              or:origin="or:intended">
    <interface>
      <name>et-0/0/0</name>
      <description>Test interface</description>
      <mtu or:origin="or:system">1500</mtu>
    </interface>
  </interfaces>

If the FRU is removed, the interface data is removed from
<operational>.
