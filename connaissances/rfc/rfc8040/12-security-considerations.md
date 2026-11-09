---
rfc: 8040
section: "12. Security Considerations"
titre: "Security Considerations"
nso_version: "6.7"
---


# 12. Security Considerations

Section 2.1 states that "a RESTCONF server MUST support the TLS
protocol [RFC5246]."  This language leaves open the possibility that
a RESTCONF server might also support future versions of the TLS
protocol.  Of specific concern, TLS 1.3 [TLS1.3] introduces support
for 0-RTT handshakes that can lead to security issues for RESTCONF
APIs, as described in Appendix B.1 of the TLS 1.3 document.  It is
therefore RECOMMENDED that RESTCONF servers do not support 0-RTT at
all (not even for idempotent requests) until an update to this RFC
guides otherwise.

Section 2.5 recommends authentication based on TLS client
certificates but allows the use of any authentication scheme defined
in the "Hypertext Transfer Protocol (HTTP) Authentication Scheme
Registry".  Implementations need to be aware that the strengths of
these methods vary greatly and that some may be considered
experimental.  Selection of any of these schemes SHOULD be performed
after reading the Security Considerations section of the RFC
associated with the scheme's registry entry.

The "ietf-restconf-monitoring" YANG module defined in this memo is
designed to be accessed via the NETCONF protocol [RFC6241].  The
lowest NETCONF layer is the secure transport layer, and the
mandatory-to-implement secure transport is Secure Shell (SSH)
[RFC6242].  The NETCONF access control model [RFC6536] provides the
means to restrict access for particular NETCONF users to a
preconfigured subset of all available NETCONF protocol operations and
content.

The lowest RESTCONF layer is HTTPS, and the mandatory-to-implement
secure transport is TLS [RFC5246].  The RESTCONF protocol uses the
NETCONF access control model [RFC6536], which provides the means to
restrict access for particular RESTCONF users to a preconfigured
subset of all available RESTCONF protocol operations and content.

This section provides security considerations for the resources
defined by the RESTCONF protocol.  Security considerations for HTTPS
are defined in [RFC7230].  Aside from the "ietf-restconf-monitoring"
module (Section 9) and the "ietf-yang-library" module (Section 10),
RESTCONF does not specify which YANG modules a server needs to
support.  Security considerations for the other modules manipulated
by RESTCONF can be found in the documents defining those YANG
modules.

Configuration information is by its very nature sensitive.  Its
transmission in the clear and without integrity checking leaves
devices open to classic eavesdropping and false data injection

attacks.  Configuration information often contains passwords, user
names, service descriptions, and topological information, all of
which are sensitive.  There are many patterns of attack that have
been observed through operational practice with existing management
interfaces.  It would be wise for implementers to research them and
take them into account when implementing this protocol.

Different environments may well allow different rights prior to, and
then after, authentication.  When a RESTCONF operation is not
properly authorized, the RESTCONF server MUST return a "401
Unauthorized" status-line.  Note that authorization information can
be exchanged in the form of configuration information, which is all
the more reason to ensure the security of the connection.  Note that
it is possible for a client to detect configuration changes in data
resources it is not authorized to access by monitoring changes in the
"ETag" and "Last-Modified" header fields returned by the server for
the datastore resource.

A RESTCONF server implementation SHOULD attempt to prevent system
disruption due to excessive resource consumption required to fulfill
edit requests via the POST, PUT, and PATCH methods.  On such an
implementation, it may be possible to construct an attack that
attempts to consume all available memory or other resource types.
