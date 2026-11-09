# RFC 6241 — Network Configuration Protocol (NETCONF)

Source : `docs/rfc/rfc6241_netconf.html` (dossier `docs/` non modifié). Découpage par section, texte copié fidèlement.
Version NSO : 6.7. Nombre de fichiers de section : 128.

## Sections

| Fichier | Section | Titre |
|---------|---------|-------|
| [00-preambule.md](00-preambule.md) | preambule | Preamble |
| [01-introduction.md](01-introduction.md) | 1 | Introduction |
| [01-01-terminology.md](01-01-terminology.md) | 1.1 | Terminology |
| [01-02-protocol-overview.md](01-02-protocol-overview.md) | 1.2 | Protocol Overview |
| [01-03-capabilities.md](01-03-capabilities.md) | 1.3 | Capabilities |
| [01-04-separation-of-configuration-and-state-data.md](01-04-separation-of-configuration-and-state-data.md) | 1.4 | Separation of Configuration and State Data |
| [02-transport-protocol-requirements.md](02-transport-protocol-requirements.md) | 2 | Transport Protocol Requirements |
| [02-01-connection-oriented-operation.md](02-01-connection-oriented-operation.md) | 2.1 | Connection-Oriented Operation |
| [02-02-authentication-integrity-and-confidentiality.md](02-02-authentication-integrity-and-confidentiality.md) | 2.2 | Authentication, Integrity, and Confidentiality |
| [02-03-mandatory-transport-protocol.md](02-03-mandatory-transport-protocol.md) | 2.3 | Mandatory Transport Protocol |
| [03-xml-considerations.md](03-xml-considerations.md) | 3 | XML Considerations |
| [03-01-namespace.md](03-01-namespace.md) | 3.1 | Namespace |
| [03-02-document-type-declarations.md](03-02-document-type-declarations.md) | 3.2 | Document Type Declarations |
| [04-rpc-model.md](04-rpc-model.md) | 4 | RPC Model |
| [04-01-rpc-element.md](04-01-rpc-element.md) | 4.1 | <rpc> Element |
| [04-02-rpc-reply-element.md](04-02-rpc-reply-element.md) | 4.2 | <rpc-reply> Element |
| [04-03-rpc-error-element.md](04-03-rpc-error-element.md) | 4.3 | <rpc-error> Element |
| [04-04-ok-element.md](04-04-ok-element.md) | 4.4 | <ok> Element |
| [04-05-pipelining.md](04-05-pipelining.md) | 4.5 | Pipelining |
| [05-configuration-model.md](05-configuration-model.md) | 5 | Configuration Model |
| [05-01-configuration-datastores.md](05-01-configuration-datastores.md) | 5.1 | Configuration Datastores |
| [05-02-data-modeling.md](05-02-data-modeling.md) | 5.2 | Data Modeling |
| [06-subtree-filtering.md](06-subtree-filtering.md) | 6 | Subtree Filtering |
| [06-01-overview.md](06-01-overview.md) | 6.1 | Overview |
| [06-02-subtree-filter-components.md](06-02-subtree-filter-components.md) | 6.2 | Subtree Filter Components |
| [06-02-01-namespace-selection.md](06-02-01-namespace-selection.md) | 6.2.1 | Namespace Selection |
| [06-02-02-attribute-match-expressions.md](06-02-02-attribute-match-expressions.md) | 6.2.2 | Attribute Match Expressions |
| [06-02-03-containment-nodes.md](06-02-03-containment-nodes.md) | 6.2.3 | Containment Nodes |
| [06-02-04-selection-nodes.md](06-02-04-selection-nodes.md) | 6.2.4 | Selection Nodes |
| [06-02-05-content-match-nodes.md](06-02-05-content-match-nodes.md) | 6.2.5 | Content Match Nodes |
| [06-03-subtree-filter-processing.md](06-03-subtree-filter-processing.md) | 6.3 | Subtree Filter Processing |
| [06-04-subtree-filtering-examples.md](06-04-subtree-filtering-examples.md) | 6.4 | Subtree Filtering Examples |
| [06-04-01-no-filter.md](06-04-01-no-filter.md) | 6.4.1 | No Filter |
| [06-04-02-empty-filter.md](06-04-02-empty-filter.md) | 6.4.2 | Empty Filter |
| [06-04-03-select-the-entire-users-subtree.md](06-04-03-select-the-entire-users-subtree.md) | 6.4.3 | Select the Entire <users> Subtree |
| [06-04-04-select-all-name-elements-within-the-users-subtree.md](06-04-04-select-all-name-elements-within-the-users-subtree.md) | 6.4.4 | Select All <name> Elements within the <users> Subtree |
| [06-04-05-one-specific-user-entry.md](06-04-05-one-specific-user-entry.md) | 6.4.5 | One Specific <user> Entry |
| [06-04-06-specific-elements-from-a-specific-user-entry.md](06-04-06-specific-elements-from-a-specific-user-entry.md) | 6.4.6 | Specific Elements from a Specific <user> Entry |
| [06-04-07-multiple-subtrees.md](06-04-07-multiple-subtrees.md) | 6.4.7 | Multiple Subtrees |
| [06-04-08-elements-with-attribute-naming.md](06-04-08-elements-with-attribute-naming.md) | 6.4.8 | Elements with Attribute Naming |
| [07-protocol-operations.md](07-protocol-operations.md) | 7 | Protocol Operations |
| [07-01-get-config.md](07-01-get-config.md) | 7.1 | <get-config> |
| [07-02-edit-config.md](07-02-edit-config.md) | 7.2 | <edit-config> |
| [07-03-copy-config.md](07-03-copy-config.md) | 7.3 | <copy-config> |
| [07-04-delete-config.md](07-04-delete-config.md) | 7.4 | <delete-config> |
| [07-05-lock.md](07-05-lock.md) | 7.5 | <lock> |
| [07-06-unlock.md](07-06-unlock.md) | 7.6 | <unlock> |
| [07-07-get.md](07-07-get.md) | 7.7 | <get> |
| [07-08-close-session.md](07-08-close-session.md) | 7.8 | <close-session> |
| [07-09-kill-session.md](07-09-kill-session.md) | 7.9 | <kill-session> |
| [08-capabilities.md](08-capabilities.md) | 8 | Capabilities |
| [08-01-capabilities-exchange.md](08-01-capabilities-exchange.md) | 8.1 | Capabilities Exchange |
| [08-02-writable-running-capability.md](08-02-writable-running-capability.md) | 8.2 | Writable-Running Capability |
| [08-02-01-description.md](08-02-01-description.md) | 8.2.1 | Description |
| [08-02-02-dependencies.md](08-02-02-dependencies.md) | 8.2.2 | Dependencies |
| [08-02-03-capability-identifier.md](08-02-03-capability-identifier.md) | 8.2.3 | Capability Identifier |
| [08-02-04-new-operations.md](08-02-04-new-operations.md) | 8.2.4 | New Operations |
| [08-02-05-modifications-to-existing-operations.md](08-02-05-modifications-to-existing-operations.md) | 8.2.5 | Modifications to Existing Operations |
| [08-02-05-01-edit-config.md](08-02-05-01-edit-config.md) | 8.2.5.1 | <edit-config> |
| [08-02-05-02-copy-config.md](08-02-05-02-copy-config.md) | 8.2.5.2 | <copy-config> |
| [08-03-candidate-configuration-capability.md](08-03-candidate-configuration-capability.md) | 8.3 | Candidate Configuration Capability |
| [08-03-01-description.md](08-03-01-description.md) | 8.3.1 | Description |
| [08-03-02-dependencies.md](08-03-02-dependencies.md) | 8.3.2 | Dependencies |
| [08-03-03-capability-identifier.md](08-03-03-capability-identifier.md) | 8.3.3 | Capability Identifier |
| [08-03-04-new-operations.md](08-03-04-new-operations.md) | 8.3.4 | New Operations |
| [08-03-04-01-commit.md](08-03-04-01-commit.md) | 8.3.4.1 | <commit> |
| [08-03-04-02-discard-changes.md](08-03-04-02-discard-changes.md) | 8.3.4.2 | <discard-changes> |
| [08-03-05-modifications-to-existing-operations.md](08-03-05-modifications-to-existing-operations.md) | 8.3.5 | Modifications to Existing Operations |
| [08-03-05-01-get-config-edit-config-copy-config-and-validate.md](08-03-05-01-get-config-edit-config-copy-config-and-validate.md) | 8.3.5.1 | <get-config>, <edit-config>, <copy-config>, and <validate> |
| [08-03-05-02-lock-and-unlock.md](08-03-05-02-lock-and-unlock.md) | 8.3.5.2 | <lock> and <unlock> |
| [08-04-confirmed-commit-capability.md](08-04-confirmed-commit-capability.md) | 8.4 | Confirmed Commit Capability |
| [08-04-01-description.md](08-04-01-description.md) | 8.4.1 | Description |
| [08-04-02-dependencies.md](08-04-02-dependencies.md) | 8.4.2 | Dependencies |
| [08-04-03-capability-identifier.md](08-04-03-capability-identifier.md) | 8.4.3 | Capability Identifier |
| [08-04-04-new-operations.md](08-04-04-new-operations.md) | 8.4.4 | New Operations |
| [08-04-04-01-cancel-commit.md](08-04-04-01-cancel-commit.md) | 8.4.4.1 | <cancel-commit> |
| [08-04-05-modifications-to-existing-operations.md](08-04-05-modifications-to-existing-operations.md) | 8.4.5 | Modifications to Existing Operations |
| [08-04-05-01-commit.md](08-04-05-01-commit.md) | 8.4.5.1 | <commit> |
| [08-05-rollback-on-error-capability.md](08-05-rollback-on-error-capability.md) | 8.5 | Rollback-on-Error Capability |
| [08-05-01-description.md](08-05-01-description.md) | 8.5.1 | Description |
| [08-05-02-dependencies.md](08-05-02-dependencies.md) | 8.5.2 | Dependencies |
| [08-05-03-capability-identifier.md](08-05-03-capability-identifier.md) | 8.5.3 | Capability Identifier |
| [08-05-04-new-operations.md](08-05-04-new-operations.md) | 8.5.4 | New Operations |
| [08-05-05-modifications-to-existing-operations.md](08-05-05-modifications-to-existing-operations.md) | 8.5.5 | Modifications to Existing Operations |
| [08-05-05-01-edit-config.md](08-05-05-01-edit-config.md) | 8.5.5.1 | <edit-config> |
| [08-06-validate-capability.md](08-06-validate-capability.md) | 8.6 | Validate Capability |
| [08-06-01-description.md](08-06-01-description.md) | 8.6.1 | Description |
| [08-06-02-dependencies.md](08-06-02-dependencies.md) | 8.6.2 | Dependencies |
| [08-06-03-capability-identifier.md](08-06-03-capability-identifier.md) | 8.6.3 | Capability Identifier |
| [08-06-04-new-operations.md](08-06-04-new-operations.md) | 8.6.4 | New Operations |
| [08-06-04-01-validate.md](08-06-04-01-validate.md) | 8.6.4.1 | <validate> |
| [08-06-05-modifications-to-existing-operations.md](08-06-05-modifications-to-existing-operations.md) | 8.6.5 | Modifications to Existing Operations |
| [08-06-05-01-edit-config.md](08-06-05-01-edit-config.md) | 8.6.5.1 | <edit-config> |
| [08-07-distinct-startup-capability.md](08-07-distinct-startup-capability.md) | 8.7 | Distinct Startup Capability |
| [08-07-01-description.md](08-07-01-description.md) | 8.7.1 | Description |
| [08-07-02-dependencies.md](08-07-02-dependencies.md) | 8.7.2 | Dependencies |
| [08-07-03-capability-identifier.md](08-07-03-capability-identifier.md) | 8.7.3 | Capability Identifier |
| [08-07-04-new-operations.md](08-07-04-new-operations.md) | 8.7.4 | New Operations |
| [08-07-05-modifications-to-existing-operations.md](08-07-05-modifications-to-existing-operations.md) | 8.7.5 | Modifications to Existing Operations |
| [08-07-05-01-general.md](08-07-05-01-general.md) | 8.7.5.1 | General |
| [08-08-url-capability.md](08-08-url-capability.md) | 8.8 | URL Capability |
| [08-08-01-description.md](08-08-01-description.md) | 8.8.1 | Description |
| [08-08-02-dependencies.md](08-08-02-dependencies.md) | 8.8.2 | Dependencies |
| [08-08-03-capability-identifier.md](08-08-03-capability-identifier.md) | 8.8.3 | Capability Identifier |
| [08-08-04-new-operations.md](08-08-04-new-operations.md) | 8.8.4 | New Operations |
| [08-08-05-modifications-to-existing-operations.md](08-08-05-modifications-to-existing-operations.md) | 8.8.5 | Modifications to Existing Operations |
| [08-08-05-01-edit-config.md](08-08-05-01-edit-config.md) | 8.8.5.1 | <edit-config> |
| [08-08-05-02-copy-config.md](08-08-05-02-copy-config.md) | 8.8.5.2 | <copy-config> |
| [08-08-05-03-delete-config.md](08-08-05-03-delete-config.md) | 8.8.5.3 | <delete-config> |
| [08-08-05-04-validate.md](08-08-05-04-validate.md) | 8.8.5.4 | <validate> |
| [08-09-xpath-capability.md](08-09-xpath-capability.md) | 8.9 | XPath Capability |
| [08-09-01-description.md](08-09-01-description.md) | 8.9.1 | Description |
| [08-09-02-dependencies.md](08-09-02-dependencies.md) | 8.9.2 | Dependencies |
| [08-09-03-capability-identifier.md](08-09-03-capability-identifier.md) | 8.9.3 | Capability Identifier |
| [08-09-04-new-operations.md](08-09-04-new-operations.md) | 8.9.4 | New Operations |
| [08-09-05-modifications-to-existing-operations.md](08-09-05-modifications-to-existing-operations.md) | 8.9.5 | Modifications to Existing Operations |
| [08-09-05-01-get-config-and-get.md](08-09-05-01-get-config-and-get.md) | 8.9.5.1 | <get-config> and <get> |
| [09-security-considerations.md](09-security-considerations.md) | 9 | Security Considerations |
| [10-iana-considerations.md](10-iana-considerations.md) | 10 | IANA Considerations |
| [10-01-netconf-xml-namespace.md](10-01-netconf-xml-namespace.md) | 10.1 | NETCONF XML Namespace |
| [10-02-netconf-xml-schema.md](10-02-netconf-xml-schema.md) | 10.2 | NETCONF XML Schema |
| [10-03-netconf-yang-module.md](10-03-netconf-yang-module.md) | 10.3 | NETCONF YANG Module |
| [10-04-netconf-capability-urns.md](10-04-netconf-capability-urns.md) | 10.4 | NETCONF Capability URNs |
| [11-contributors.md](11-contributors.md) | 11 | Contributors |
| [12-acknowledgements.md](12-acknowledgements.md) | 12 | Acknowledgements |
| [13-references.md](13-references.md) | 13 | References |
| [13-01-normative-references.md](13-01-normative-references.md) | 13.1 | Normative References |
| [13-02-informative-references.md](13-02-informative-references.md) | 13.2 | Informative References |
