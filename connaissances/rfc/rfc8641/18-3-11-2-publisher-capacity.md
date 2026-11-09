---
rfc: 8641
section: "3.11.2"
titre: "3.11.2. Publisher Capacity"
nso_version: "6.7"
---

#### 3.11.2. Publisher Capacity


   It is far preferable to decline a subscription request than to accept
   such a request when it cannot be met.

   Whether or not a subscription can be supported will be determined by
   a combination of several factors, such as the subscription update
   trigger (on-change or periodic), the period in which to report
   changes (one-second periods will consume more resources than one-hour
   periods), the amount of data in the datastore subtree that is being
   subscribed to, and the number and combination of other subscriptions
   that are concurrently being serviced.
