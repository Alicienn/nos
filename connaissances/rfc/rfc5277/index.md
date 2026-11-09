# RFC 5277 — Notifications NETCONF

Source : `docs/rfc/rfc5277.txt` (dossier `docs/` non modifié). Découpage par section, texte copié fidèlement.
Version NSO : 6.7. Nombre de fichiers de section : 46.

## Sections

| Fichier | Section | Titre |
|---------|---------|-------|
| [00-preambule.md](00-preambule.md) | preambule | Preamble |
| [01-introduction.md](01-introduction.md) | 1 | Introduction |
| [01-01-definition-of-terms.md](01-01-definition-of-terms.md) | 1.1 | Definition of Terms |
| [01-02-motivation.md](01-02-motivation.md) | 1.2 | Motivation |
| [01-03-event-notifications-in-netconf.md](01-03-event-notifications-in-netconf.md) | 1.3 | Event Notifications in NETCONF |
| [02-notification-related-operations.md](02-notification-related-operations.md) | 2 | Notification-Related Operations |
| [02-01-subscribing-to-receive-event-notifications.md](02-01-subscribing-to-receive-event-notifications.md) | 2.1 | Subscribing to Receive Event Notifications |
| [02-01-01-create-subscription.md](02-01-01-create-subscription.md) | 2.1.1 | <create-subscription> |
| [02-01-01-01-usage-example.md](02-01-01-01-usage-example.md) | 2.1.1.1 | Usage Example |
| [02-02-sending-event-notifications.md](02-02-sending-event-notifications.md) | 2.2 | Sending Event Notifications |
| [02-02-01-notification.md](02-02-01-notification.md) | 2.2.1 | <notification> |
| [02-03-terminating-the-subscription.md](02-03-terminating-the-subscription.md) | 2.3 | Terminating the Subscription |
| [03-supporting-concepts.md](03-supporting-concepts.md) | 3 | Supporting Concepts |
| [03-01-capabilities-exchange.md](03-01-capabilities-exchange.md) | 3.1 | Capabilities Exchange |
| [03-01-01-capability-identifier.md](03-01-01-capability-identifier.md) | 3.1.1 | Capability Identifier |
| [03-01-02-capability-example.md](03-01-02-capability-example.md) | 3.1.2 | Capability Example |
| [03-02-event-streams.md](03-02-event-streams.md) | 3.2 | Event Streams |
| [03-02-01-event-stream-definition.md](03-02-01-event-stream-definition.md) | 3.2.1 | Event Stream Definition |
| [03-02-02-event-stream-content-format.md](03-02-02-event-stream-content-format.md) | 3.2.2 | Event Stream Content Format |
| [03-02-03-default-event-stream.md](03-02-03-default-event-stream.md) | 3.2.3 | Default Event Stream |
| [03-02-04-event-stream-sources.md](03-02-04-event-stream-sources.md) | 3.2.4 | Event Stream Sources |
| [03-02-05-event-stream-discovery.md](03-02-05-event-stream-discovery.md) | 3.2.5 | Event Stream Discovery |
| [03-02-05-01-name-retrieval-using-get-operation.md](03-02-05-01-name-retrieval-using-get-operation.md) | 3.2.5.1 | Name Retrieval Using <get> Operation |
| [03-02-05-02-event-stream-subscription.md](03-02-05-02-event-stream-subscription.md) | 3.2.5.2 | Event Stream Subscription |
| [03-02-05-02-01-filtering-event-stream-contents.md](03-02-05-02-01-filtering-event-stream-contents.md) | 3.2.5.2.1 | Filtering Event Stream Contents |
| [03-03-01-overview.md](03-03-01-overview.md) | 3.3.1 | Overview |
| [03-03-02-creating-a-subscription-with-replay.md](03-03-02-creating-a-subscription-with-replay.md) | 3.3.2 | Creating a Subscription with Replay |
| [03-04-notification-management-schema.md](03-04-notification-management-schema.md) | 3.4 | Notification Management Schema |
| [03-05-subscriptions-data.md](03-05-subscriptions-data.md) | 3.5 | Subscriptions Data |
| [03-06-filter-mechanics.md](03-06-filter-mechanics.md) | 3.6 | Filter Mechanics |
| [03-06-01-filtering.md](03-06-01-filtering.md) | 3.6.1 | Filtering |
| [03-07-message-flow.md](03-07-message-flow.md) | 3.7 | Message Flow |
| [04-xml-schema-for-event-notifications.md](04-xml-schema-for-event-notifications.md) | 4 | XML Schema for Event Notifications |
| [05-filtering-examples.md](05-filtering-examples.md) | 5 | Filtering Examples |
| [05-01-subtree-filtering.md](05-01-subtree-filtering.md) | 5.1 | Subtree Filtering |
| [05-02-xpath-filters.md](05-02-xpath-filters.md) | 5.2 | XPATH Filters |
| [06-interleave-capability.md](06-interleave-capability.md) | 6 | Interleave Capability |
| [06-01-description.md](06-01-description.md) | 6.1 | Description |
| [06-02-dependencies.md](06-02-dependencies.md) | 6.2 | Dependencies |
| [06-03-capability-identifier.md](06-03-capability-identifier.md) | 6.3 | Capability Identifier |
| [06-04-new-operations.md](06-04-new-operations.md) | 6.4 | New Operations |
| [06-05-modifications-to-existing-operations.md](06-05-modifications-to-existing-operations.md) | 6.5 | Modifications to Existing Operations |
| [07-security-considerations.md](07-security-considerations.md) | 7 | Security Considerations |
| [08-iana-considerations.md](08-iana-considerations.md) | 8 | IANA Considerations |
| [09-acknowledgements.md](09-acknowledgements.md) | 9 | Acknowledgements |
| [10-normative-references.md](10-normative-references.md) | 10 | Normative References |
