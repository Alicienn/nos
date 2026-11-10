---
source: "rfc8639.html"
version_doc: "rfc"
rfc: 8639
section: "7"
titre: "Transport Requirements"
pages: [67, 68]

---

<!-- page: 67 -->

# 7. Transport Requirements

This section provides requirements for any subscribed notification
transport supporting the solution presented in this document.

The transport selected by the subscriber to reach the publisher MUST
be able to support multiple "establish-subscription" requests made in
the same transport session.

For both configured and dynamic subscriptions, the publisher MUST
authenticate a receiver via some transport-level mechanism before
sending any event records that the receiver is authorized to see.  In
addition, the receiver MUST authenticate the publisher at the
transport level.  The result is mutual authentication between
the two.

A secure transport is highly recommended.  Beyond this, the publisher
MUST ensure that the receiver has sufficient authorization to perform
the function it is requesting against the specific subset of content
involved.

A specification for a transport built upon this document may or may
not choose to require the use of the same logical channel for the
RPCs and the event records.  However, the event records and the
subscription state change notifications MUST be sent on the same
transport session to ensure properly ordered delivery.

A specification for a transport MUST identify any encodings that are
supported.  If a configured subscription's transport allows different
encodings, the specification MUST identify the default encoding.

<!-- page: 68 -->
A subscriber that includes a "dscp" leaf in an "establish-
subscription" request will need to understand and consider what the
corresponding DSCP value represents in the domain of the publisher.

Additional transport requirements will be dictated by the choice of
transport used with a subscription.  For an example of such
requirements, see [RFC8640].
