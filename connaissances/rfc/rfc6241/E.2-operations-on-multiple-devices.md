---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.2"
titre: "Operations on Multiple Devices"
pages: [111, 111]

---

<!-- page: 111 -->

# E.2. Operations on Multiple Devices

When a configuration change requires updates across a number of
devices, care needs to be taken to provide the required transaction
semantics.  The NETCONF protocol contains sufficient primitives upon
which transaction-oriented operations can be built.  Providing
complete transactional semantics across multiple devices is
prohibitively expensive, but the size and number of windows for
failure scenarios can be reduced.

There are two classes of multi-device operations.  The first class
allows the operation to fail on individual devices without requiring
all devices to revert to their original state.  The operation can be
retried at a later time, or its failure simply reported to the user.
An example of this class might be adding an NTP server.  For this
class of operations, failure avoidance and recovery are focused on
the individual device.  This means recovery of the device, reporting
the failure, and perhaps scheduling another attempt.

The second class is more interesting, requiring that the operation
should complete on all devices or be fully reversed.  The network
should either be transformed into a new state or be reset to its
original state.  For example, a change to a VPN may require updates
to a number of devices.  Another example of this might be adding a
class-of-service definition.  Leaving the network in a state where
only a portion of the devices have been updated with the new
definition will lead to future failures when the definition is
referenced.

To give transactional semantics, the same steps used in single-device
operations listed above are used, but are performed in parallel
across all devices.  Configuration locks should be acquired on all
target devices and kept until all devices are updated and the changes
made permanent.  Configuration changes should be uploaded and
validation performed across all devices.  Checkpoints should be made
on each device.  Then the running configuration can be changed,
tested, and made permanent.  If any of these steps fail, the previous
configurations can be restored on any devices upon which they were
changed.  After the changes have been completely implemented or
completely discarded, the locks on each device can be released.
