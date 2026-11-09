---
rfc: 5277
section: "2.1"
titre: "Subscribing to Receive Event Notifications"
nso_version: "6.7"
---
2.1.  Subscribing to Receive Event Notifications

   The event notification subscription is initiated by the NETCONF
   client and responded to by the NETCONF server.  A subscription is
   bound to a single stream for the lifetime of the subscription.  When
   the event notification subscription is created, the events of
   interest are specified.



Chisholm & Trevino          Standards Track                     [Page 5]

RFC 5277              NETCONF Event Notifications              July 2008


   Content for an event notification subscription can be selected by
   applying user-specified filters.

