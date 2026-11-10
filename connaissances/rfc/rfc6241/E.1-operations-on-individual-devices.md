---
source: "rfc6241_netconf.html"
version_doc: "rfc"
rfc: 6241
section: "E.1"
titre: "Operations on Individual Devices"
pages: [106, 106]

---

<!-- page: 106 -->

# E.1. Operations on Individual Devices

Consider the work involved in performing a configuration update
against a single individual device.  In making a change to the
configuration, the application needs to build trust that its change
has been made correctly and that it has not impacted the operation of
the device.  The application (and the application user) should feel
confident that their change has not damaged the network.

Protecting each individual device consists of a number of steps:

o  Acquiring the configuration lock.

o  Checkpointing the running configuration.

o  Loading and validating the incoming configuration.

o  Changing the running configuration.

o  Testing the new configuration.

o  Making the change permanent (if desired).

o  Releasing the configuration lock.

Let's look at the details of each step.
