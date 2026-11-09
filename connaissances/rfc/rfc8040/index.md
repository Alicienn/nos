# RFC 8040 — sections

Découpage de la RFC 8040 (rfc8040_restconf.html) par section.

| Fichier | Section |
|---|---|
| [1. Introduction](./1-introduction.md) | 1. Introduction |
| [1.1. Terminology](./1.1-terminology.md) | 1.1. Terminology |
| [1.1.1. NETCONF](./1.1.1-netconf.md) | 1.1.1. NETCONF |
| [1.1.2. HTTP](./1.1.2-http.md) | 1.1.2. HTTP |
| [1.1.3. YANG](./1.1.3-yang.md) | 1.1.3. YANG |
| [1.1.4. NETCONF Notifications](./1.1.4-netconf-notifications.md) | 1.1.4. NETCONF Notifications |
| [1.1.5. Terms](./1.1.5-terms.md) | 1.1.5. Terms |
| [1.1.6. URI Template and Examples](./1.1.6-uri-template-and-examples.md) | 1.1.6. URI Template and Examples |
| [1.1.7. Tree Diagrams](./1.1.7-tree-diagrams.md) | 1.1.7. Tree Diagrams |
| [1.2. Subset of NETCONF Functionality](./1.2-subset-of-netconf-functionality.md) | 1.2. Subset of NETCONF Functionality |
| [1.3. Data-Model-Driven API](./1.3-data-model-driven-api.md) | 1.3. Data-Model-Driven API |
| [1.4. Coexistence with NETCONF](./1.4-coexistence-with-netconf.md) | 1.4. Coexistence with NETCONF |
| [1.5. RESTCONF Extensibility](./1.5-restconf-extensibility.md) | 1.5. RESTCONF Extensibility |
| [2. Transport Protocol](./2-transport-protocol.md) | 2. Transport Protocol |
| [2.1. Integrity and Confidentiality](./2.1-integrity-and-confidentiality.md) | 2.1. Integrity and Confidentiality |
| [2.2. HTTPS with X.509v3 Certificates](./2.2-https-with-x-509v3-certificates.md) | 2.2. HTTPS with X.509v3 Certificates |
| [2.3. Certificate Validation](./2.3-certificate-validation.md) | 2.3. Certificate Validation |
| [2.4. Authenticated Server Identity](./2.4-authenticated-server-identity.md) | 2.4. Authenticated Server Identity |
| [2.5. Authenticated Client Identity](./2.5-authenticated-client-identity.md) | 2.5. Authenticated Client Identity |
| [3. Resources](./3-resources.md) | 3. Resources |
| [3.1. Root Resource Discovery](./3.1-root-resource-discovery.md) | 3.1. Root Resource Discovery |
| [3.2. RESTCONF Media Types](./3.2-restconf-media-types.md) | 3.2. RESTCONF Media Types |
| [3.3. API Resource](./3.3-api-resource.md) | 3.3. API Resource |
| [3.3.1. {+restconf}/data](./3.3.1-restconf-data.md) | 3.3.1. {+restconf}/data |
| [3.3.2. {+restconf}/operations](./3.3.2-restconf-operations.md) | 3.3.2. {+restconf}/operations |
| [3.3.3. {+restconf}/yang-library-version](./3.3.3-restconf-yang-library-version.md) | 3.3.3. {+restconf}/yang-library-version |
| [3.4. Datastore Resource](./3.4-datastore-resource.md) | 3.4. Datastore Resource |
| [3.4.1. Edit Collision Prevention](./3.4.1-edit-collision-prevention.md) | 3.4.1. Edit Collision Prevention |
| [3.4.1.1. Timestamp](./3.4.1.1-timestamp.md) | 3.4.1.1. Timestamp |
| [3.4.1.2. Entity-Tag](./3.4.1.2-entity-tag.md) | 3.4.1.2. Entity-Tag |
| [3.4.1.3. Update Procedure](./3.4.1.3-update-procedure.md) | 3.4.1.3. Update Procedure |
| [3.5. Data Resource](./3.5-data-resource.md) | 3.5. Data Resource |
| [3.5.1. Timestamp](./3.5.1-timestamp.md) | 3.5.1. Timestamp |
| [3.5.2. Entity-Tag](./3.5.2-entity-tag.md) | 3.5.2. Entity-Tag |
| [3.5.3. Encoding Data Resource Identifiers in the Request URI](./3.5.3-encoding-data-resource-identifiers-in-the-request-uri.md) | 3.5.3. Encoding Data Resource Identifiers in the Request URI |
| [3.5.3.1. ABNF for Data Resource Identifiers](./3.5.3.1-abnf-for-data-resource-identifiers.md) | 3.5.3.1. ABNF for Data Resource Identifiers |
| [3.5.4. Default Handling](./3.5.4-default-handling.md) | 3.5.4. Default Handling |
| [3.6. Operation Resource](./3.6-operation-resource.md) | 3.6. Operation Resource |
| [3.6.1. Encoding Operation Resource Input Parameters](./3.6.1-encoding-operation-resource-input-parameters.md) | 3.6.1. Encoding Operation Resource Input Parameters |
| [3.6.2. Encoding Operation Resource Output Parameters](./3.6.2-encoding-operation-resource-output-parameters.md) | 3.6.2. Encoding Operation Resource Output Parameters |
| [3.6.3. Encoding Operation Resource Errors](./3.6.3-encoding-operation-resource-errors.md) | 3.6.3. Encoding Operation Resource Errors |
| [3.7. Schema Resource](./3.7-schema-resource.md) | 3.7. Schema Resource |
| [3.8. Event Stream Resource](./3.8-event-stream-resource.md) | 3.8. Event Stream Resource |
| [3.9. "errors" YANG Data Template](./3.9-errors-yang-data-template.md) | 3.9. "errors" YANG Data Template |
| [4. RESTCONF Methods](./4-restconf-methods.md) | 4. RESTCONF Methods |
| [4.1. OPTIONS](./4.1-options.md) | 4.1. OPTIONS |
| [4.2. HEAD](./4.2-head.md) | 4.2. HEAD |
| [4.3. GET](./4.3-get.md) | 4.3. GET |
| [4.4. POST](./4.4-post.md) | 4.4. POST |
| [4.4.1. Create Resource Mode](./4.4.1-create-resource-mode.md) | 4.4.1. Create Resource Mode |
| [4.4.2. Invoke Operation Mode](./4.4.2-invoke-operation-mode.md) | 4.4.2. Invoke Operation Mode |
| [4.5. PUT](./4.5-put.md) | 4.5. PUT |
| [4.6. PATCH](./4.6-patch.md) | 4.6. PATCH |
| [4.6.1. Plain Patch](./4.6.1-plain-patch.md) | 4.6.1. Plain Patch |
| [4.7. DELETE](./4.7-delete.md) | 4.7. DELETE |
| [4.8. Query Parameters](./4.8-query-parameters.md) | 4.8. Query Parameters |
| [4.8.1. The "content" Query Parameter](./4.8.1-the-content-query-parameter.md) | 4.8.1. The "content" Query Parameter |
| [4.8.2. The "depth" Query Parameter](./4.8.2-the-depth-query-parameter.md) | 4.8.2. The "depth" Query Parameter |
| [4.8.3. The "fields" Query Parameter](./4.8.3-the-fields-query-parameter.md) | 4.8.3. The "fields" Query Parameter |
| [4.8.4. The "filter" Query Parameter](./4.8.4-the-filter-query-parameter.md) | 4.8.4. The "filter" Query Parameter |
| [4.8.5. The "insert" Query Parameter](./4.8.5-the-insert-query-parameter.md) | 4.8.5. The "insert" Query Parameter |
| [4.8.6. The "point" Query Parameter](./4.8.6-the-point-query-parameter.md) | 4.8.6. The "point" Query Parameter |
| [4.8.7. The "start-time" Query Parameter](./4.8.7-the-start-time-query-parameter.md) | 4.8.7. The "start-time" Query Parameter |
| [4.8.8. The "stop-time" Query Parameter](./4.8.8-the-stop-time-query-parameter.md) | 4.8.8. The "stop-time" Query Parameter |
| [4.8.9. The "with-defaults" Query Parameter](./4.8.9-the-with-defaults-query-parameter.md) | 4.8.9. The "with-defaults" Query Parameter |
| [5. Messages](./5-messages.md) | 5. Messages |
| [5.1. Request URI Structure](./5.1-request-uri-structure.md) | 5.1. Request URI Structure |
| [5.2. Message Encoding](./5.2-message-encoding.md) | 5.2. Message Encoding |
| [5.3. RESTCONF Metadata](./5.3-restconf-metadata.md) | 5.3. RESTCONF Metadata |
| [5.3.1. XML Metadata Encoding Example](./5.3.1-xml-metadata-encoding-example.md) | 5.3.1. XML Metadata Encoding Example |
| [5.3.2. JSON Metadata Encoding Example](./5.3.2-json-metadata-encoding-example.md) | 5.3.2. JSON Metadata Encoding Example |
| [5.4. Return Status](./5.4-return-status.md) | 5.4. Return Status |
| [5.5. Message Caching](./5.5-message-caching.md) | 5.5. Message Caching |
| [6. Notifications](./6-notifications.md) | 6. Notifications |
| [6.1. Server Support](./6.1-server-support.md) | 6.1. Server Support |
| [6.2. Event Streams](./6.2-event-streams.md) | 6.2. Event Streams |
| [6.3. Subscribing to Receive Notifications](./6.3-subscribing-to-receive-notifications.md) | 6.3. Subscribing to Receive Notifications |
| [6.3.1. NETCONF Event Stream](./6.3.1-netconf-event-stream.md) | 6.3.1. NETCONF Event Stream |
| [6.4. Receiving Event Notifications](./6.4-receiving-event-notifications.md) | 6.4. Receiving Event Notifications |
| [7. Error Reporting](./7-error-reporting.md) | 7. Error Reporting |
| [7.1. Error Response Message](./7.1-error-response-message.md) | 7.1. Error Response Message |
| [8. RESTCONF Module](./8-restconf-module.md) | 8. RESTCONF Module |
| [9. RESTCONF Monitoring](./9-restconf-monitoring.md) | 9. RESTCONF Monitoring |
| [9.1. restconf-state/capabilities](./9.1-restconf-state-capabilities.md) | 9.1. restconf-state/capabilities |
| [9.1.1. Query Parameter URIs](./9.1.1-query-parameter-uris.md) | 9.1.1. Query Parameter URIs |
| [9.1.2. The "defaults" Protocol Capability URI](./9.1.2-the-defaults-protocol-capability-uri.md) | 9.1.2. The "defaults" Protocol Capability URI |
| [9.2. restconf-state/streams](./9.2-restconf-state-streams.md) | 9.2. restconf-state/streams |
| [9.3. RESTCONF Monitoring Module](./9.3-restconf-monitoring-module.md) | 9.3. RESTCONF Monitoring Module |
| [10. YANG Module Library](./10-yang-module-library.md) | 10. YANG Module Library |
| [10.1. modules-state/module](./10.1-modules-state-module.md) | 10.1. modules-state/module |
| [11. IANA Considerations](./11-iana-considerations.md) | 11. IANA Considerations |
| [11.1. The "restconf" Relation Type](./11.1-the-restconf-relation-type.md) | 11.1. The "restconf" Relation Type |
| [11.2. Registrations for New URIs and YANG Modules](./11.2-registrations-for-new-uris-and-yang-modules.md) | 11.2. Registrations for New URIs and YANG Modules |
| [11.3. Media Types](./11.3-media-types.md) | 11.3. Media Types |
| [11.3.1. Media Type "application/yang-data+xml"](./11.3.1-media-type-application-yang-data-xml.md) | 11.3.1. Media Type "application/yang-data+xml" |
| [11.3.2. Media Type "application/yang-data+json"](./11.3.2-media-type-application-yang-data-json.md) | 11.3.2. Media Type "application/yang-data+json" |
| [11.4. RESTCONF Capability URNs](./11.4-restconf-capability-urns.md) | 11.4. RESTCONF Capability URNs |
| [11.5. Registration of "restconf" URN Sub-namespace](./11.5-registration-of-restconf-urn-sub-namespace.md) | 11.5. Registration of "restconf" URN Sub-namespace |
| [12. Security Considerations](./12-security-considerations.md) | 12. Security Considerations |
| [13. References](./13-references.md) | 13. References |
| [13.1. Normative References](./13.1-normative-references.md) | 13.1. Normative References |
| [13.2. Informative References](./13.2-informative-references.md) | 13.2. Informative References |

## Voisins

- [`../`](../) — index des RFC