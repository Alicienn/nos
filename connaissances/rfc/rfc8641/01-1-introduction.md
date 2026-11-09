---
rfc: 8641
section: "1"
titre: "1. Introduction"
nso_version: "6.7"
---

## 1. Introduction


   Traditional approaches for providing visibility into managed entities
   from a remote system have been built on polling.  With polling, data
   is periodically requested and retrieved by a client from a server to
   stay up to date.  However, there are issues associated with polling-
   based management:

   o  Polling incurs significant latency.  This latency prohibits many
      types of applications.

   o  Polling cycles may be missed, and requests may be delayed or get
      lost -- often when the network is under stress and the need for
      the data is the greatest.

   o  Polling requests may undergo slight fluctuations, resulting in
      intervals of different lengths.  The resulting data is difficult
      to calibrate and compare.

   o  For applications that monitor for changes, many remote polling
      cycles place unwanted and ultimately wasteful load on the network,
      devices, and applications, particularly when changes occur only
      infrequently.

   A more effective alternative to polling is for an application to
   receive automatic and continuous updates from a targeted subset of a
   datastore.  Accordingly, there is a need for a service that
   (1) allows applications to subscribe to updates from a datastore and
   (2) enables the server (also referred to as the "publisher") to push
   and, in effect, stream those updates.  The requirements for such a
   service have been documented in [RFC7923].

   This document defines a corresponding solution that is built on
   top of [RFC8639].  Supplementing that work are YANG data model
   augmentations, extended RPCs, and new datastore-specific update
   notifications.  Transport options provided in [RFC8639] will work
   seamlessly with this solution.
