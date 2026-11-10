---
source: "rfc8641.html"
version_doc: "rfc"
rfc: 8641
section: "3"
titre: "Solution Overview"
pages: [6, 6]

---

<!-- page: 6 -->

# 3. Solution Overview

This document specifies a solution that provides a subscription
service for updates from a datastore.  This solution supports dynamic
as well as configured subscriptions to updates of datastore nodes.
Subscriptions specify when notification messages (also referred to as
"push updates") should be sent and what data to include in update
records.  Datastore node updates are subsequently pushed from the
publisher to the receiver per the terms of the subscription.
