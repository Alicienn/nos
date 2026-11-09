---
rfc: 5277
section: "3.2.5.2"
titre: "Event Stream Subscription"
nso_version: "6.7"
---
3.2.5.2.  Event Stream Subscription

   A NETCONF client may request from the NETCONF server the list of
   event streams available to this session and then issue a <create-
   subscription> request with the desired event stream name.  Omitting
   the event stream name from the <create-subscription> request results
   in subscription to the default NETCONF event stream.








Chisholm & Trevino          Standards Track                    [Page 14]

RFC 5277              NETCONF Event Notifications              July 2008


