---
rfc: 5277
section: "2.3"
titre: "Terminating the Subscription"
nso_version: "6.7"
---
2.3.  Terminating the Subscription

   Closing of the event notification subscription can be done by using
   the <close-session> operation from the subscriptions session or
   terminating the NETCONF session ( <kill-session> ) or the underlying
   transport session from another session.  If a stop time is provided
   when the subscription is created, the subscription will terminate
   after the stop time is reached.  In this case, the NETCONF session
   will still be an active session.









Chisholm & Trevino          Standards Track                     [Page 9]

RFC 5277              NETCONF Event Notifications              July 2008


