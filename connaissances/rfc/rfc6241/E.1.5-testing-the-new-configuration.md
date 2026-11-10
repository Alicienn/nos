---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1.5"
titre: "Testing the New Configuration"
pages: [109, 109]

---

<!-- page: 109 -->

# E.1.5. Testing the New Configuration

Now that the incoming configuration has been integrated into the
running configuration, the application needs to gain trust that the
change has affected the device in the way intended without affecting
it negatively.

To gain this confidence, the application can run tests of the
operational state of the device.  The nature of the test is dependent
on the nature of the change and is outside the scope of this
document.  Such tests may include reachability from the system
running the application (using ping), changes in reachability to the
rest of the network (by comparing the device's routing table), or
inspection of the particular change (looking for operational evidence
of the BGP peer that was just added).
