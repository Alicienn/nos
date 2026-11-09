---
rfc: 8641
section: "4.4.3"
titre: "4.4.3. \"delete-subscription\" RPC"
nso_version: "6.7"
---

#### 4.4.3. "delete-subscription" RPC


   To stop receiving updates from a subscription and effectively delete
   a subscription that had previously been established using an
   "establish-subscription" RPC, a subscriber can send a
   "delete-subscription" RPC, which takes as its only input the
   subscription's "id".  This RPC is unmodified from [RFC8639].
