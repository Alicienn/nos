//! RFC 8639 non-applicability justifications for the J7 scope.

// RFC 8639 §2.3 QoS; WP702 §1 explicitly excludes DSCP, weighting and dependencies from J7.
// WP703 §2.1 describes the dynamic subscriptions manager; it does not implement publisher QoS.
// exigence-na: RFC8639-2.3-MUST-1 WP702 §1 excludes DSCP marking of J7 notifications.
// exigence-na: RFC8639-2.3-MUST-2 WP702 §1 excludes honoring the publisher DSCP markings of J7.
// exigence-na: RFC8639-2.3-MUST-3 WP702 §1 excludes QoS weighted scheduling of J7.
// exigence-na: RFC8639-2.3-MUST-4 WP702 §1 excludes QoS subscription dependencies of J7.
// exigence-na: RFC8639-2.3-MUST-5 WP702 §1 excludes the order of QoS-dependent messages of J7.
// exigence-na: RFC8639-2.3-MUST-6 WP702 §1 excludes handling of dependency references of J7.

// RFC 8639 §2.5 concerns subscriptions configured on the publisher side.
// WP702 §1 explicitly excludes them from J7; WP703 §2.1 defines only the dynamic subscription API.
// exigence-na: RFC8639-2.5-MUST-1 WP702 §1 excludes management of configured subscriptions of J7.
// exigence-na: RFC8639-2.5-MUST-2 WP702 §1 excludes the default network interface of the configured publisher.
// exigence-na: RFC8639-2.5.1-MUST-1 WP702 §1 excludes state transitions of configured receivers.
// exigence-na: RFC8639-2.5.1-MUST-2 WP702 §1 excludes suspension of configured receivers.
// exigence-na: RFC8639-2.5.1-MUST-3 WP702 §1 excludes resumption of configured receivers.
// exigence-na: RFC8639-2.5.2-MUST-1 WP702 §1 excludes configuration of publisher subscriptions.
// exigence-na: RFC8639-2.5.2-MUST-2 WP702 §1 excludes transport augmentations of configured receivers.
// exigence-na: RFC8639-2.5.6-MUST-1 WP702 §1 excludes replay of configured subscriptions.
// exigence-na: RFC8639-2.5.7-MUST-1 WP702 §1 excludes publisher support for the configured feature.
