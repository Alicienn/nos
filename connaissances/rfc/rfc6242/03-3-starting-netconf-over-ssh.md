---
rfc: 6242
section: "3"
titre: "3. Starting NETCONF over SSH"
nso_version: "6.7"
---

# 3. Starting NETCONF over SSH

   To run NETCONF over SSH, the SSH client will first establish an SSH
   transport connection using the SSH transport protocol, and the SSH
   client and SSH server will exchange keys for message integrity and
   encryption.  The SSH client will then invoke the "ssh-userauth"
   service to authenticate the user, as described in the SSH



Wasserman                    Standards Track                    [Page 2]

RFC 6242                    NETCONF over SSH                   June 2011


   authentication protocol [RFC4252].  Once the user has been
   successfully authenticated, the SSH client will invoke the
   "ssh-connection" service, also known as the SSH connection protocol.

   The username provided by the SSH implementation will be made
   available to the NETCONF message layer as the NETCONF username
   without modification.  If the username does not comply to the NETCONF
   requirements on usernames [RFC6241], i.e., the username is not
   representable in XML, the SSH session MUST be dropped.  Any
   transformations applied to the authenticated identity of the SSH
   client made by the SSH server (e.g., via authentication services or
   mappings to system accounts) are outside the scope of this document.

   After the ssh-connection service is established, the SSH client will
   open a channel of type "session", which will result in an SSH
   session.

   Once the SSH session has been established, the NETCONF client will
   invoke NETCONF as an SSH subsystem called "netconf".  Subsystem
   support is a feature of SSH version 2 (SSHv2) and is not included in
   SSHv1.  Running NETCONF as an SSH subsystem avoids the need for the
   script to recognize shell prompts or skip over extraneous
   information, such as a system message that is sent at shell start-up.

   In order to allow NETCONF traffic to be easily identified and
   filtered by firewalls and other network devices, NETCONF servers MUST
   default to providing access to the "netconf" SSH subsystem only when
   the SSH session is established using the IANA-assigned TCP port 830.
   Servers SHOULD be configurable to allow access to the netconf SSH
   subsystem over other ports.

   A user (or application) could use the following command line to
   invoke NETCONF as an SSH subsystem on the IANA-assigned port:

   [user@client]$ ssh -s server.example.org -p 830 netconf

   Note that the -s option causes the command ("netconf") to be invoked
   as an SSH subsystem.

## 3.1. Capabilities Exchange

   As specified in [RFC6241], the NETCONF server indicates its
   capabilities by sending an XML document containing a <hello> element
   as soon as the NETCONF session is established.  The NETCONF client
   can parse this message to determine which NETCONF capabilities are
   supported by the NETCONF server.





Wasserman                    Standards Track                    [Page 3]

RFC 6242                    NETCONF over SSH                   June 2011


   As [RFC6241] states, the NETCONF client also sends an XML document
   containing a <hello> element to indicate the NETCONF client's
   capabilities to the NETCONF server.  The document containing the
   <hello> element is the first XML document that the NETCONF client
   sends after the NETCONF session is established.

   The following example shows a capability exchange.  Data sent by the
   NETCONF client are marked with "C:", and data sent by the NETCONF
   server are marked with "S:".

   S: <?xml version="1.0" encoding="UTF-8"?>
   S: <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   S:   <capabilities>
   S:     <capability>
   S:       urn:ietf:params:netconf:base:1.1
   S:     </capability>
   S:     <capability>
   S:       urn:ietf:params:ns:netconf:capability:startup:1.0
   S:     </capability>
   S:   </capabilities>
   S:   <session-id>4</session-id>
   S: </hello>
   S: ]]>]]>

   C: <?xml version="1.0" encoding="UTF-8"?>
   C: <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
   C:   <capabilities>
   C:     <capability>
   C:       urn:ietf:params:netconf:base:1.1
   C:     </capability>
   C:   </capabilities>
   C: </hello>
   C: ]]>]]>

   Although the example shows the NETCONF server sending a <hello>
   message followed by the NETCONF client's <hello> message, both sides
   will send the message as soon as the NETCONF subsystem is
   initialized, perhaps simultaneously.
