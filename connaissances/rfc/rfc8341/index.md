# RFC 8341 — sections

Découpage de la RFC 8341 (rfc8341.html) par section.

| Fichier | Section |
|---|---|
| [1. Introduction](./1-introduction.md) | 1. Introduction |
| [1.1. Terminology](./1.1-terminology.md) | 1.1. Terminology |
| [1.2. Changes since RFC 6536](./1.2-changes-since-rfc-6536.md) | 1.2. Changes since RFC 6536 |
| [2. Access Control Design Objectives](./2-access-control-design-objectives.md) | 2. Access Control Design Objectives |
| [2.1. Access Control Points](./2.1-access-control-points.md) | 2.1. Access Control Points |
| [2.2. Simplicity](./2.2-simplicity.md) | 2.2. Simplicity |
| [2.3. Procedural Interface](./2.3-procedural-interface.md) | 2.3. Procedural Interface |
| [2.4. Datastore Access](./2.4-datastore-access.md) | 2.4. Datastore Access |
| [2.5. Users and Groups](./2.5-users-and-groups.md) | 2.5. Users and Groups |
| [2.6. Maintenance](./2.6-maintenance.md) | 2.6. Maintenance |
| [2.7. Configuration Capabilities](./2.7-configuration-capabilities.md) | 2.7. Configuration Capabilities |
| [2.8. Identifying Security-Sensitive Content](./2.8-identifying-security-sensitive-content.md) | 2.8. Identifying Security-Sensitive Content |
| [3. NETCONF Access Control Model (NACM)](./3-netconf-access-control-model-nacm.md) | 3. NETCONF Access Control Model (NACM) |
| [3.1. Overview](./3.1-overview.md) | 3.1. Overview |
| [3.1.1. Features](./3.1.1-features.md) | 3.1.1. Features |
| [3.1.2. External Dependencies](./3.1.2-external-dependencies.md) | 3.1.2. External Dependencies |
| [3.1.3. Message Processing Model](./3.1.3-message-processing-model.md) | 3.1.3. Message Processing Model |
| [3.2. Datastore Access](./3.2-datastore-access.md) | 3.2. Datastore Access |
| [3.2.1. Mapping New Datastores to NACM](./3.2.1-mapping-new-datastores-to-nacm.md) | 3.2.1. Mapping New Datastores to NACM |
| [3.2.2. Access Rights](./3.2.2-access-rights.md) | 3.2.2. Access Rights |
| [3.2.3. RESTCONF Methods](./3.2.3-restconf-methods.md) | 3.2.3. RESTCONF Methods |
| [3.2.4. <get> and <get-config> Operations](./3.2.4-get-and-get-config-operations.md) | 3.2.4. <get> and <get-config> Operations |
| [3.2.5. <edit-config> Operation](./3.2.5-edit-config-operation.md) | 3.2.5. <edit-config> Operation |
| [3.2.6. <copy-config> Operation](./3.2.6-copy-config-operation.md) | 3.2.6. <copy-config> Operation |
| [3.2.7. <delete-config> Operation](./3.2.7-delete-config-operation.md) | 3.2.7. <delete-config> Operation |
| [3.2.8. <commit> Operation](./3.2.8-commit-operation.md) | 3.2.8. <commit> Operation |
| [3.2.9. <discard-changes> Operation](./3.2.9-discard-changes-operation.md) | 3.2.9. <discard-changes> Operation |
| [3.2.10. <kill-session> Operation](./3.2.10-kill-session-operation.md) | 3.2.10. <kill-session> Operation |
| [3.3. Model Components](./3.3-model-components.md) | 3.3. Model Components |
| [3.3.1. Users](./3.3.1-users.md) | 3.3.1. Users |
| [3.3.2. Groups](./3.3.2-groups.md) | 3.3.2. Groups |
| [3.3.3. Emergency Recovery Session](./3.3.3-emergency-recovery-session.md) | 3.3.3. Emergency Recovery Session |
| [3.3.4. Global Enforcement Controls](./3.3.4-global-enforcement-controls.md) | 3.3.4. Global Enforcement Controls |
| [3.3.4.1. enable-nacm Switch](./3.3.4.1-enable-nacm-switch.md) | 3.3.4.1. enable-nacm Switch |
| [3.3.4.2. read-default Switch](./3.3.4.2-read-default-switch.md) | 3.3.4.2. read-default Switch |
| [3.3.4.3. write-default Switch](./3.3.4.3-write-default-switch.md) | 3.3.4.3. write-default Switch |
| [3.3.4.4. exec-default Switch](./3.3.4.4-exec-default-switch.md) | 3.3.4.4. exec-default Switch |
| [3.3.4.5. enable-external-groups Switch](./3.3.4.5-enable-external-groups-switch.md) | 3.3.4.5. enable-external-groups Switch |
| [3.3.5. Access Control Rules](./3.3.5-access-control-rules.md) | 3.3.5. Access Control Rules |
| [3.4. Access Control Enforcement Procedures](./3.4-access-control-enforcement-procedures.md) | 3.4. Access Control Enforcement Procedures |
| [3.4.1. Initial Operation](./3.4.1-initial-operation.md) | 3.4.1. Initial Operation |
| [3.4.2. Session Establishment](./3.4.2-session-establishment.md) | 3.4.2. Session Establishment |
| [3.4.3. "access-denied" Error Handling](./3.4.3-access-denied-error-handling.md) | 3.4.3. "access-denied" Error Handling |
| [3.4.4. Incoming RPC Message Validation](./3.4.4-incoming-rpc-message-validation.md) | 3.4.4. Incoming RPC Message Validation |
| [3.4.5. Data Node Access Validation](./3.4.5-data-node-access-validation.md) | 3.4.5. Data Node Access Validation |
| [3.4.6. Outgoing <notification> Authorization](./3.4.6-outgoing-notification-authorization.md) | 3.4.6. Outgoing <notification> Authorization |
| [3.5. Data Model Definitions](./3.5-data-model-definitions.md) | 3.5. Data Model Definitions |
| [3.5.1. Data Organization](./3.5.1-data-organization.md) | 3.5.1. Data Organization |
| [3.5.2. YANG Module](./3.5.2-yang-module.md) | 3.5.2. YANG Module |
| [4. IANA Considerations](./4-iana-considerations.md) | 4. IANA Considerations |
| [5. Security Considerations](./5-security-considerations.md) | 5. Security Considerations |
| [5.1. NACM Configuration and Monitoring Considerations](./5.1-nacm-configuration-and-monitoring-considerations.md) | 5.1. NACM Configuration and Monitoring Considerations |
| [5.2. General Configuration Issues](./5.2-general-configuration-issues.md) | 5.2. General Configuration Issues |
| [5.3. Data Model Design Considerations](./5.3-data-model-design-considerations.md) | 5.3. Data Model Design Considerations |
| [6. References](./6-references.md) | 6. References |
| [6.1. Normative References](./6.1-normative-references.md) | 6.1. Normative References |
| [6.2. Informative References](./6.2-informative-references.md) | 6.2. Informative References |

## Voisins

- [`../`](../) — index des RFC