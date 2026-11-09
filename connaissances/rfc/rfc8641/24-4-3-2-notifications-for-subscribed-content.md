---
rfc: 8641
section: "4.3.2"
titre: "4.3.2. Notifications for Subscribed Content"
nso_version: "6.7"
---

#### 4.3.2. Notifications for Subscribed Content


   Along with the subscribed content, there are other objects that might
   be part of a "push-update" or "push-change-update" notification.

   o  An "id" (that identifies the subscription).  This object MUST be
      transported along with the subscribed contents.  It allows a
      receiver to determine which subscription resulted in a particular
      update record.

   o  An "incomplete-update" leaf.  This leaf indicates that not all
      changes that have occurred since the last update are actually
      included with this update.  In other words, the publisher has
      failed to fulfill its full subscription obligations.  (For
      example, a datastore was unable to provide the full set of
      datastore nodes to a publisher process.)  To facilitate the
      resynchronization of on-change subscriptions, a publisher MAY
      subsequently send a "push-update" containing a full selection
      snapshot of subscribed data.
