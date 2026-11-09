---
rfc: 5277
section: "2.1.1.1"
titre: "Usage Example"
nso_version: "6.7"
---
2.1.1.1.  Usage Example

   The following demonstrates creating a simple subscription.  More
   complex examples can be found in section 5.

   <netconf:rpc message-id="101"
         xmlns:netconf="urn:ietf:params:xml:ns:netconf:base:1.0">
       <create-subscription
           xmlns="urn:ietf:params:xml:ns:netconf:notification:1.0">
       </create-subscription>
   </netconf:rpc>








Chisholm & Trevino          Standards Track                     [Page 8]

RFC 5277              NETCONF Event Notifications              July 2008


