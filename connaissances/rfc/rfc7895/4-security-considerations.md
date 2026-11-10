---
source: "rfc7895.txt"
version_doc: "rfc"
rfc: 7895
section: "4"
titre: "Security Considerations"
pages: [11, 12]

---

<!-- page: 11 -->

# 4. Security Considerations

The YANG module defined in this memo is designed to be accessed via
the NETCONF protocol [RFC6241].  The lowest NETCONF layer is the
secure transport layer and the mandatory-to-implement secure
transport is SSH [RFC6242].  The NETCONF access control model
[RFC6536] provides the means to restrict access for particular
NETCONF users to a pre-configured subset of all available NETCONF
protocol operations and content.

Some of the readable data nodes in this YANG module may be considered
sensitive or vulnerable in some network environments.  It is thus
important to control read access (e.g., via get, get-config, or
notification) to these data nodes.  These are the subtrees and data
nodes and their sensitivity/vulnerability:

o  /modules-state/module: The module list used in a server
   implementation may help an attacker identify the server
   capabilities and server implementations with known bugs.  Although
   some of this information may be available to all users via the
   NETCONF <hello> message (or similar messages in other management
   protocols), this YANG module potentially exposes additional
   details that could be of some assistance to an attacker.  Server
   vulnerabilities may be specific to particular modules, module
   revisions, module features, or even module deviations.  This
   information is included in each module entry.  For example, if a
   particular operation on a particular data node is known to cause a
   server to crash or significantly degrade device performance, then

<!-- page: 12 -->
   the module list information will help an attacker identify server
   implementations with such a defect, in order to launch a denial-
   of-service attack on the device.
