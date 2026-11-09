---
rfc: 8639
section: "8. Security Considerations"
titre: "Security Considerations"
nso_version: "6.7"
---


# 8. Security Considerations

The YANG module specified in this document defines a schema for data
that is designed to be accessed via network management protocols such
as NETCONF [RFC6241] or RESTCONF [RFC8040].  The lowest NETCONF layer
is the secure transport layer, and the mandatory-to-implement secure
transport is Secure Shell (SSH) [RFC6242].  The lowest RESTCONF layer
is HTTPS, and the mandatory-to-implement secure transport is TLS
[RFC5246].

The Network Configuration Access Control Model (NACM) [RFC8341]
provides the means to restrict access for particular NETCONF or
RESTCONF users to a preconfigured subset of all available NETCONF or
RESTCONF protocol operations and content.

With configured subscriptions, one or more publishers could be used
to overwhelm a receiver.  To counter this, notification messages
SHOULD NOT be sent to any receiver that does not support this
specification.  Receivers that do not want notification messages need
only terminate or refuse any transport sessions from the publisher.

When a receiver of a configured subscription gets a new
"subscription-started" message for a known subscription where it is
already consuming events, it may indicate that an attacker has done
something that has momentarily disrupted receiver connectivity.  To
acquire events lost during this interval, the receiver SHOULD
retrieve any event records generated since the last event record was
received.  This can be accomplished by establishing a separate
dynamic replay subscription with the same filtering criteria with the
publisher, assuming that the publisher supports the "replay" feature.

For dynamic subscriptions, implementations need to protect against
malicious or buggy subscribers that may send a large number of
"establish-subscription" requests and thereby use up system
resources.  To cover this possibility, operators SHOULD monitor for
such cases and, if discovered, take remedial action to limit the
resources used, such as suspending or terminating a subset of the
subscriptions or, if the underlying transport is session based,
terminating the underlying transport session.

The replay mechanisms described in Sections 2.4.2.1 and 2.5.6 provide
access to historical event records.  By design, the access control
model that protects these records could enable subscribers to view
data to which they were not authorized at the time of collection.

Using DNS names for configured subscription's receiver "name" lookups
can cause situations where the name resolves differently than
expected on the publisher, so the recipient would be different than
expected.

An attacker that can cause the publisher to use an incorrect time can
induce message replay by setting the time in the past and can
introduce a risk of message loss by setting the time in the future.

There are a number of data nodes defined in this YANG module that are
writable/creatable/deletable (i.e., config true, which is the
default).  These data nodes may be considered sensitive or vulnerable
in some network environments.  Write operations (e.g., edit-config)
to these data nodes without proper protection can have a negative
effect on network operations.  These are the subtrees and data nodes
and their sensitivity/vulnerability:

Container: "/filters"

o  "stream-subtree-filter": Updating a filter could increase the
   computational complexity of all referencing subscriptions.

o  "stream-xpath-filter": Updating a filter could increase the
   computational complexity of all referencing subscriptions.

Container: "/subscriptions"

The following considerations are only relevant for configuration
operations made upon configured subscriptions:

o  "configured-replay": Can be used to send a large number of event
   records to a receiver.

o  "dependency": Can be used to force important traffic to be queued
   behind updates that are not as important.

o  "dscp": If unvalidated, can result in the sending of traffic with
   a higher-priority marking than warranted.

o  "id": Can overwrite an existing subscription, perhaps one
   configured by another entity.

o  "name": Adding a new key entry can be used to attempt to send
   traffic to an unwilling receiver.

o  "replay-start-time": Can be used to push very large logs, wasting
   resources.

o  "source-address": The configured address might not be able to
   reach a desired receiver.

o  "source-interface": The configured interface might not be able to
   reach a desired receiver.

o  "source-vrf": Can place a subscription in a virtual network where
   receivers are not entitled to view the subscribed content.

o  "stop-time": Could be used to terminate content at an inopportune
   time.

o  "stream": Could set a subscription to an event stream that does
   not contain content permitted for the targeted receivers.

o  "stream-filter-name": Could be set to a filter that is not
   relevant to the event stream.

o  "stream-subtree-filter": A complex filter can increase the
   computational resources for this subscription.

o  "stream-xpath-filter": A complex filter can increase the
   computational resources for this subscription.

o  "weighting": Allocating a large weight can overwhelm the dequeuing
   of other subscriptions.

Some of the readable data nodes in this YANG module may be considered
sensitive or vulnerable in some network environments.  It is thus
important to control read access (e.g., via get, get-config, or
notification) to these data nodes.  These are the subtrees and data
nodes and their sensitivity/vulnerability:

Container: "/streams"

o  "name": If access control is not properly configured, can expose
   system internals to those who should not have access to this
   information.

o  "replay-support": If access control is not properly configured,
   can expose logs to those who should not have access.

Container: "/subscriptions"

o  "excluded-event-records": This leaf can provide information about
   filtered event records.  A network operator should have the proper
   permissions to know about such filtering.  However, exposing the
   count of excluded events to a receiver could leak information
   about the presence of access control filters that might be in
   place for that receiver.

o  "subscription": Different operational teams might have a desire to
   set varying subsets of subscriptions.  Access control should be
   designed to permit read access to just the allowed set.

Some of the RPC operations in this YANG module may be considered
sensitive or vulnerable in some network environments.  It is thus
important to control access to these operations.  These are the
operations and their sensitivity/vulnerability:

RPC: all

o  If a malicious or buggy subscriber sends an unexpectedly large
   number of RPCs, the result might be an excessive use of system
   resources on the publisher just to determine that these
   subscriptions should be declined.  In such a situation,
   subscription interactions MAY be terminated by terminating the
   transport session.

RPC: "delete-subscription"

o  No special considerations.

RPC: "establish-subscription"

o  Subscriptions could overload a publisher's resources.  For this
   reason, publishers MUST ensure that they have sufficient resources
   to fulfill this request; otherwise, they MUST reject the request.

RPC: "kill-subscription"

o  The "kill-subscription" RPC MUST be secured so that only
   connections with administrative rights are able to invoke
   this RPC.

RPC: "modify-subscription"

o  Subscriptions could overload a publisher's resources.  For this
   reason, publishers MUST ensure that they have sufficient resources
   to fulfill this request; otherwise, they MUST reject the request.
