# RFC 6020 — YANG 1.0 — Un langage de modélisation de données pour NETCONF

Source : `docs/rfc/rfc6020.html` (dossier `docs/` non modifié). Découpage par section, texte copié fidèlement.
Version NSO : 6.7. Nombre de fichiers de section : 290.

## Sections

| Fichier | Section | Titre |
|---------|---------|-------|
| [00-preambule.md](00-preambule.md) | preambule | Preamble |
| [01-introduction.md](01-introduction.md) | 1 | Introduction |
| [02-keywords.md](02-keywords.md) | 2 | Keywords |
| [03-terminology.md](03-terminology.md) | 3 | Terminology |
| [03-01-mandatory-nodes.md](03-01-mandatory-nodes.md) | 3.1 | Mandatory Nodes |
| [04-yang-overview.md](04-yang-overview.md) | 4 | YANG Overview |
| [04-01-functional-overview.md](04-01-functional-overview.md) | 4.1 | Functional Overview |
| [04-02-language-overview.md](04-02-language-overview.md) | 4.2 | Language Overview |
| [04-02-01-modules-and-submodules.md](04-02-01-modules-and-submodules.md) | 4.2.1 | Modules and Submodules |
| [04-02-02-data-modeling-basics.md](04-02-02-data-modeling-basics.md) | 4.2.2 | Data Modeling Basics |
| [04-02-02-01-leaf-nodes.md](04-02-02-01-leaf-nodes.md) | 4.2.2.1 | Leaf Nodes |
| [04-02-02-02-leaf-list-nodes.md](04-02-02-02-leaf-list-nodes.md) | 4.2.2.2 | Leaf-List Nodes |
| [04-02-02-03-container-nodes.md](04-02-02-03-container-nodes.md) | 4.2.2.3 | Container Nodes |
| [04-02-02-04-list-nodes.md](04-02-02-04-list-nodes.md) | 4.2.2.4 | List Nodes |
| [04-02-02-05-example-module.md](04-02-02-05-example-module.md) | 4.2.2.5 | Example Module |
| [04-02-03-state-data.md](04-02-03-state-data.md) | 4.2.3 | State Data |
| [04-02-04-built-in-types.md](04-02-04-built-in-types.md) | 4.2.4 | Built-In Types |
| [04-02-05-derived-types-typedef.md](04-02-05-derived-types-typedef.md) | 4.2.5 | Derived Types (typedef) |
| [04-02-06-reusable-node-groups-grouping.md](04-02-06-reusable-node-groups-grouping.md) | 4.2.6 | Reusable Node Groups (grouping) |
| [04-02-07-choices.md](04-02-07-choices.md) | 4.2.7 | Choices |
| [04-02-08-extending-data-models-augment.md](04-02-08-extending-data-models-augment.md) | 4.2.8 | Extending Data Models (augment) |
| [04-02-09-rpc-definitions.md](04-02-09-rpc-definitions.md) | 4.2.9 | RPC Definitions |
| [04-02-10-notification-definitions.md](04-02-10-notification-definitions.md) | 4.2.10 | Notification Definitions |
| [05-language-concepts.md](05-language-concepts.md) | 5 | Language Concepts |
| [05-01-modules-and-submodules.md](05-01-modules-and-submodules.md) | 5.1 | Modules and Submodules |
| [05-01-01-import-and-include-by-revision.md](05-01-01-import-and-include-by-revision.md) | 5.1.1 | Import and Include by Revision |
| [05-01-02-module-hierarchies.md](05-01-02-module-hierarchies.md) | 5.1.2 | Module Hierarchies |
| [05-02-file-layout.md](05-02-file-layout.md) | 5.2 | File Layout |
| [05-03-xml-namespaces.md](05-03-xml-namespaces.md) | 5.3 | XML Namespaces |
| [05-03-01-yang-xml-namespace.md](05-03-01-yang-xml-namespace.md) | 5.3.1 | YANG XML Namespace |
| [05-04-resolving-grouping-type-and-identity-names.md](05-04-resolving-grouping-type-and-identity-names.md) | 5.4 | Resolving Grouping, Type, and Identity Names |
| [05-05-nested-typedefs-and-groupings.md](05-05-nested-typedefs-and-groupings.md) | 5.5 | Nested Typedefs and Groupings |
| [05-06-conformance.md](05-06-conformance.md) | 5.6 | Conformance |
| [05-06-01-basic-behavior.md](05-06-01-basic-behavior.md) | 5.6.1 | Basic Behavior |
| [05-06-02-optional-features.md](05-06-02-optional-features.md) | 5.6.2 | Optional Features |
| [05-06-03-deviations.md](05-06-03-deviations.md) | 5.6.3 | Deviations |
| [05-06-04-announcing-conformance-information-in-the-hello-message.md](05-06-04-announcing-conformance-information-in-the-hello-message.md) | 5.6.4 | Announcing Conformance Information in the <hello> Message |
| [05-06-04-01-modules.md](05-06-04-01-modules.md) | 5.6.4.1 | Modules |
| [05-06-04-02-features.md](05-06-04-02-features.md) | 5.6.4.2 | Features |
| [05-06-04-03-deviations.md](05-06-04-03-deviations.md) | 5.6.4.3 | Deviations |
| [05-07-data-store-modification.md](05-07-data-store-modification.md) | 5.7 | Data Store Modification |
| [06-yang-syntax.md](06-yang-syntax.md) | 6 | YANG Syntax |
| [06-01-lexical-tokenization.md](06-01-lexical-tokenization.md) | 6.1 | Lexical Tokenization |
| [06-01-01-comments.md](06-01-01-comments.md) | 6.1.1 | Comments |
| [06-01-02-tokens.md](06-01-02-tokens.md) | 6.1.2 | Tokens |
| [06-01-03-quoting.md](06-01-03-quoting.md) | 6.1.3 | Quoting |
| [06-01-03-01-quoting-examples.md](06-01-03-01-quoting-examples.md) | 6.1.3.1 | Quoting Examples |
| [06-02-identifiers.md](06-02-identifiers.md) | 6.2 | Identifiers |
| [06-02-01-identifiers-and-their-namespaces.md](06-02-01-identifiers-and-their-namespaces.md) | 6.2.1 | Identifiers and Their Namespaces |
| [06-03-statements.md](06-03-statements.md) | 6.3 | Statements |
| [06-03-01-language-extensions.md](06-03-01-language-extensions.md) | 6.3.1 | Language Extensions |
| [06-04-xpath-evaluations.md](06-04-xpath-evaluations.md) | 6.4 | XPath Evaluations |
| [06-04-01-xpath-context.md](06-04-01-xpath-context.md) | 6.4.1 | XPath Context |
| [06-05-schema-node-identifier.md](06-05-schema-node-identifier.md) | 6.5 | Schema Node Identifier |
| [07-yang-statements.md](07-yang-statements.md) | 7 | YANG Statements |
| [07-01-the-module-statement.md](07-01-the-module-statement.md) | 7.1 | The module Statement |
| [07-01-01-the-module-s-substatements.md](07-01-01-the-module-s-substatements.md) | 7.1.1 | The module's Substatements |
| [07-01-02-the-yang-version-statement.md](07-01-02-the-yang-version-statement.md) | 7.1.2 | The yang-version Statement |
| [07-01-03-the-namespace-statement.md](07-01-03-the-namespace-statement.md) | 7.1.3 | The namespace Statement |
| [07-01-04-the-prefix-statement.md](07-01-04-the-prefix-statement.md) | 7.1.4 | The prefix Statement |
| [07-01-05-the-import-statement.md](07-01-05-the-import-statement.md) | 7.1.5 | The import Statement |
| [07-01-05-01-the-import-s-revision-date-statement.md](07-01-05-01-the-import-s-revision-date-statement.md) | 7.1.5.1 | The import's revision-date Statement |
| [07-01-06-the-include-statement.md](07-01-06-the-include-statement.md) | 7.1.6 | The include Statement |
| [07-01-07-the-organization-statement.md](07-01-07-the-organization-statement.md) | 7.1.7 | The organization Statement |
| [07-01-08-the-contact-statement.md](07-01-08-the-contact-statement.md) | 7.1.8 | The contact Statement |
| [07-01-09-the-revision-statement.md](07-01-09-the-revision-statement.md) | 7.1.9 | The revision Statement |
| [07-01-09-01-the-revision-s-substatement.md](07-01-09-01-the-revision-s-substatement.md) | 7.1.9.1 | The revision's Substatement |
| [07-01-10-usage-example.md](07-01-10-usage-example.md) | 7.1.10 | Usage Example |
| [07-02-the-submodule-statement.md](07-02-the-submodule-statement.md) | 7.2 | The submodule Statement |
| [07-02-01-the-submodule-s-substatements.md](07-02-01-the-submodule-s-substatements.md) | 7.2.1 | The submodule's Substatements |
| [07-02-02-the-belongs-to-statement.md](07-02-02-the-belongs-to-statement.md) | 7.2.2 | The belongs-to Statement |
| [07-02-03-usage-example.md](07-02-03-usage-example.md) | 7.2.3 | Usage Example |
| [07-03-the-typedef-statement.md](07-03-the-typedef-statement.md) | 7.3 | The typedef Statement |
| [07-03-01-the-typedef-s-substatements.md](07-03-01-the-typedef-s-substatements.md) | 7.3.1 | The typedef's Substatements |
| [07-03-02-the-typedef-s-type-statement.md](07-03-02-the-typedef-s-type-statement.md) | 7.3.2 | The typedef's type Statement |
| [07-03-03-the-units-statement.md](07-03-03-the-units-statement.md) | 7.3.3 | The units Statement |
| [07-03-04-the-typedef-s-default-statement.md](07-03-04-the-typedef-s-default-statement.md) | 7.3.4 | The typedef's default Statement |
| [07-03-05-usage-example.md](07-03-05-usage-example.md) | 7.3.5 | Usage Example |
| [07-04-the-type-statement.md](07-04-the-type-statement.md) | 7.4 | The type Statement |
| [07-04-01-the-type-s-substatements.md](07-04-01-the-type-s-substatements.md) | 7.4.1 | The type's Substatements |
| [07-05-the-container-statement.md](07-05-the-container-statement.md) | 7.5 | The container Statement |
| [07-05-01-containers-with-presence.md](07-05-01-containers-with-presence.md) | 7.5.1 | Containers with Presence |
| [07-05-02-the-container-s-substatements.md](07-05-02-the-container-s-substatements.md) | 7.5.2 | The container's Substatements |
| [07-05-03-the-must-statement.md](07-05-03-the-must-statement.md) | 7.5.3 | The must Statement |
| [07-05-04-the-must-s-substatements.md](07-05-04-the-must-s-substatements.md) | 7.5.4 | The must's Substatements |
| [07-05-04-01-the-error-message-statement.md](07-05-04-01-the-error-message-statement.md) | 7.5.4.1 | The error-message Statement |
| [07-05-04-02-the-error-app-tag-statement.md](07-05-04-02-the-error-app-tag-statement.md) | 7.5.4.2 | The error-app-tag Statement |
| [07-05-04-03-usage-example-of-must-and-error-message.md](07-05-04-03-usage-example-of-must-and-error-message.md) | 7.5.4.3 | Usage Example of must and error-message |
| [07-05-05-the-presence-statement.md](07-05-05-the-presence-statement.md) | 7.5.5 | The presence Statement |
| [07-05-06-the-container-s-child-node-statements.md](07-05-06-the-container-s-child-node-statements.md) | 7.5.6 | The container's Child Node Statements |
| [07-05-07-xml-mapping-rules.md](07-05-07-xml-mapping-rules.md) | 7.5.7 | XML Mapping Rules |
| [07-05-08-netconf-edit-config-operations.md](07-05-08-netconf-edit-config-operations.md) | 7.5.8 | NETCONF <edit-config> Operations |
| [07-05-09-usage-example.md](07-05-09-usage-example.md) | 7.5.9 | Usage Example |
| [07-06-the-leaf-statement.md](07-06-the-leaf-statement.md) | 7.6 | The leaf Statement |
| [07-06-01-the-leaf-s-default-value.md](07-06-01-the-leaf-s-default-value.md) | 7.6.1 | The leaf's default value |
| [07-06-02-the-leaf-s-substatements.md](07-06-02-the-leaf-s-substatements.md) | 7.6.2 | The leaf's Substatements |
| [07-06-03-the-leaf-s-type-statement.md](07-06-03-the-leaf-s-type-statement.md) | 7.6.3 | The leaf's type Statement |
| [07-06-04-the-leaf-s-default-statement.md](07-06-04-the-leaf-s-default-statement.md) | 7.6.4 | The leaf's default Statement |
| [07-06-05-the-leaf-s-mandatory-statement.md](07-06-05-the-leaf-s-mandatory-statement.md) | 7.6.5 | The leaf's mandatory Statement |
| [07-06-06-xml-mapping-rules.md](07-06-06-xml-mapping-rules.md) | 7.6.6 | XML Mapping Rules |
| [07-06-07-netconf-edit-config-operations.md](07-06-07-netconf-edit-config-operations.md) | 7.6.7 | NETCONF <edit-config> Operations |
| [07-06-08-usage-example.md](07-06-08-usage-example.md) | 7.6.8 | Usage Example |
| [07-07-the-leaf-list-statement.md](07-07-the-leaf-list-statement.md) | 7.7 | The leaf-list Statement |
| [07-07-01-ordering.md](07-07-01-ordering.md) | 7.7.1 | Ordering |
| [07-07-02-the-leaf-list-s-substatements.md](07-07-02-the-leaf-list-s-substatements.md) | 7.7.2 | The leaf-list's Substatements |
| [07-07-03-the-min-elements-statement.md](07-07-03-the-min-elements-statement.md) | 7.7.3 | The min-elements Statement |
| [07-07-04-the-max-elements-statement.md](07-07-04-the-max-elements-statement.md) | 7.7.4 | The max-elements Statement |
| [07-07-05-the-ordered-by-statement.md](07-07-05-the-ordered-by-statement.md) | 7.7.5 | The ordered-by Statement |
| [07-07-05-01-ordered-by-system.md](07-07-05-01-ordered-by-system.md) | 7.7.5.1 | ordered-by system |
| [07-07-05-02-ordered-by-user.md](07-07-05-02-ordered-by-user.md) | 7.7.5.2 | ordered-by user |
| [07-07-06-xml-mapping-rules.md](07-07-06-xml-mapping-rules.md) | 7.7.6 | XML Mapping Rules |
| [07-07-07-netconf-edit-config-operations.md](07-07-07-netconf-edit-config-operations.md) | 7.7.7 | NETCONF <edit-config> Operations |
| [07-07-08-usage-example.md](07-07-08-usage-example.md) | 7.7.8 | Usage Example |
| [07-08-the-list-statement.md](07-08-the-list-statement.md) | 7.8 | The list Statement |
| [07-08-01-the-list-s-substatements.md](07-08-01-the-list-s-substatements.md) | 7.8.1 | The list's Substatements |
| [07-08-02-the-list-s-key-statement.md](07-08-02-the-list-s-key-statement.md) | 7.8.2 | The list's key Statement |
| [07-08-03-the-list-s-unique-statement.md](07-08-03-the-list-s-unique-statement.md) | 7.8.3 | The list's unique Statement |
| [07-08-03-01-usage-example.md](07-08-03-01-usage-example.md) | 7.8.3.1 | Usage Example |
| [07-08-04-the-list-s-child-node-statements.md](07-08-04-the-list-s-child-node-statements.md) | 7.8.4 | The list's Child Node Statements |
| [07-08-05-xml-mapping-rules.md](07-08-05-xml-mapping-rules.md) | 7.8.5 | XML Mapping Rules |
| [07-08-06-netconf-edit-config-operations.md](07-08-06-netconf-edit-config-operations.md) | 7.8.6 | NETCONF <edit-config> Operations |
| [07-08-07-usage-example.md](07-08-07-usage-example.md) | 7.8.7 | Usage Example |
| [07-09-the-choice-statement.md](07-09-the-choice-statement.md) | 7.9 | The choice Statement |
| [07-09-01-the-choice-s-substatements.md](07-09-01-the-choice-s-substatements.md) | 7.9.1 | The choice's Substatements |
| [07-09-02-the-choice-s-case-statement.md](07-09-02-the-choice-s-case-statement.md) | 7.9.2 | The choice's case Statement |
| [07-09-02-01-the-case-s-substatements.md](07-09-02-01-the-case-s-substatements.md) | 7.9.2.1 | The case's Substatements |
| [07-09-03-the-choice-s-default-statement.md](07-09-03-the-choice-s-default-statement.md) | 7.9.3 | The choice's default Statement |
| [07-09-04-the-choice-s-mandatory-statement.md](07-09-04-the-choice-s-mandatory-statement.md) | 7.9.4 | The choice's mandatory Statement |
| [07-09-05-xml-mapping-rules.md](07-09-05-xml-mapping-rules.md) | 7.9.5 | XML Mapping Rules |
| [07-09-06-netconf-edit-config-operations.md](07-09-06-netconf-edit-config-operations.md) | 7.9.6 | NETCONF <edit-config> Operations |
| [07-09-07-usage-example.md](07-09-07-usage-example.md) | 7.9.7 | Usage Example |
| [07-10-the-anyxml-statement.md](07-10-the-anyxml-statement.md) | 7.10 | The anyxml Statement |
| [07-10-01-the-anyxml-s-substatements.md](07-10-01-the-anyxml-s-substatements.md) | 7.10.1 | The anyxml's Substatements |
| [07-10-02-xml-mapping-rules.md](07-10-02-xml-mapping-rules.md) | 7.10.2 | XML Mapping Rules |
| [07-10-03-netconf-edit-config-operations.md](07-10-03-netconf-edit-config-operations.md) | 7.10.3 | NETCONF <edit-config> Operations |
| [07-10-04-usage-example.md](07-10-04-usage-example.md) | 7.10.4 | Usage Example |
| [07-11-the-grouping-statement.md](07-11-the-grouping-statement.md) | 7.11 | The grouping Statement |
| [07-11-01-the-grouping-s-substatements.md](07-11-01-the-grouping-s-substatements.md) | 7.11.1 | The grouping's Substatements |
| [07-11-02-usage-example.md](07-11-02-usage-example.md) | 7.11.2 | Usage Example |
| [07-12-the-uses-statement.md](07-12-the-uses-statement.md) | 7.12 | The uses Statement |
| [07-12-01-the-uses-s-substatements.md](07-12-01-the-uses-s-substatements.md) | 7.12.1 | The uses's Substatements |
| [07-12-02-the-refine-statement.md](07-12-02-the-refine-statement.md) | 7.12.2 | The refine Statement |
| [07-12-03-xml-mapping-rules.md](07-12-03-xml-mapping-rules.md) | 7.12.3 | XML Mapping Rules |
| [07-12-04-usage-example.md](07-12-04-usage-example.md) | 7.12.4 | Usage Example |
| [07-13-the-rpc-statement.md](07-13-the-rpc-statement.md) | 7.13 | The rpc Statement |
| [07-13-01-the-rpc-s-substatements.md](07-13-01-the-rpc-s-substatements.md) | 7.13.1 | The rpc's Substatements |
| [07-13-02-the-input-statement.md](07-13-02-the-input-statement.md) | 7.13.2 | The input Statement |
| [07-13-02-01-the-input-s-substatements.md](07-13-02-01-the-input-s-substatements.md) | 7.13.2.1 | The input's Substatements |
| [07-13-03-the-output-statement.md](07-13-03-the-output-statement.md) | 7.13.3 | The output Statement |
| [07-13-03-01-the-output-s-substatements.md](07-13-03-01-the-output-s-substatements.md) | 7.13.3.1 | The output's Substatements |
| [07-13-04-xml-mapping-rules.md](07-13-04-xml-mapping-rules.md) | 7.13.4 | XML Mapping Rules |
| [07-13-05-usage-example.md](07-13-05-usage-example.md) | 7.13.5 | Usage Example |
| [07-14-the-notification-statement.md](07-14-the-notification-statement.md) | 7.14 | The notification Statement |
| [07-14-01-the-notification-s-substatements.md](07-14-01-the-notification-s-substatements.md) | 7.14.1 | The notification's Substatements |
| [07-14-02-xml-mapping-rules.md](07-14-02-xml-mapping-rules.md) | 7.14.2 | XML Mapping Rules |
| [07-14-03-usage-example.md](07-14-03-usage-example.md) | 7.14.3 | Usage Example |
| [07-15-the-augment-statement.md](07-15-the-augment-statement.md) | 7.15 | The augment Statement |
| [07-15-01-the-augment-s-substatements.md](07-15-01-the-augment-s-substatements.md) | 7.15.1 | The augment's Substatements |
| [07-15-02-xml-mapping-rules.md](07-15-02-xml-mapping-rules.md) | 7.15.2 | XML Mapping Rules |
| [07-15-03-usage-example.md](07-15-03-usage-example.md) | 7.15.3 | Usage Example |
| [07-16-the-identity-statement.md](07-16-the-identity-statement.md) | 7.16 | The identity Statement |
| [07-16-01-the-identity-s-substatements.md](07-16-01-the-identity-s-substatements.md) | 7.16.1 | The identity's Substatements |
| [07-16-02-the-base-statement.md](07-16-02-the-base-statement.md) | 7.16.2 | The base Statement |
| [07-16-03-usage-example.md](07-16-03-usage-example.md) | 7.16.3 | Usage Example |
| [07-17-the-extension-statement.md](07-17-the-extension-statement.md) | 7.17 | The extension Statement |
| [07-17-01-the-extension-s-substatements.md](07-17-01-the-extension-s-substatements.md) | 7.17.1 | The extension's Substatements |
| [07-17-02-the-argument-statement.md](07-17-02-the-argument-statement.md) | 7.17.2 | The argument Statement |
| [07-17-02-01-the-argument-s-substatements.md](07-17-02-01-the-argument-s-substatements.md) | 7.17.2.1 | The argument's Substatements |
| [07-17-02-02-the-yin-element-statement.md](07-17-02-02-the-yin-element-statement.md) | 7.17.2.2 | The yin-element Statement |
| [07-17-03-usage-example.md](07-17-03-usage-example.md) | 7.17.3 | Usage Example |
| [07-18-conformance-related-statements.md](07-18-conformance-related-statements.md) | 7.18 | Conformance-Related Statements |
| [07-18-01-the-feature-statement.md](07-18-01-the-feature-statement.md) | 7.18.1 | The feature Statement |
| [07-18-01-01-the-feature-s-substatements.md](07-18-01-01-the-feature-s-substatements.md) | 7.18.1.1 | The feature's Substatements |
| [07-18-02-the-if-feature-statement.md](07-18-02-the-if-feature-statement.md) | 7.18.2 | The if-feature Statement |
| [07-18-03-the-deviation-statement.md](07-18-03-the-deviation-statement.md) | 7.18.3 | The deviation Statement |
| [07-18-03-01-the-deviation-s-substatements.md](07-18-03-01-the-deviation-s-substatements.md) | 7.18.3.1 | The deviation's Substatements |
| [07-18-03-02-the-deviate-statement.md](07-18-03-02-the-deviate-statement.md) | 7.18.3.2 | The deviate Statement |
| [07-18-03-03-usage-example.md](07-18-03-03-usage-example.md) | 7.18.3.3 | Usage Example |
| [07-19-common-statements.md](07-19-common-statements.md) | 7.19 | Common Statements |
| [07-19-01-the-config-statement.md](07-19-01-the-config-statement.md) | 7.19.1 | The config Statement |
| [07-19-02-the-status-statement.md](07-19-02-the-status-statement.md) | 7.19.2 | The status Statement |
| [07-19-03-the-description-statement.md](07-19-03-the-description-statement.md) | 7.19.3 | The description Statement |
| [07-19-04-the-reference-statement.md](07-19-04-the-reference-statement.md) | 7.19.4 | The reference Statement |
| [07-19-05-the-when-statement.md](07-19-05-the-when-statement.md) | 7.19.5 | The when Statement |
| [08-constraints.md](08-constraints.md) | 8 | Constraints |
| [08-01-constraints-on-data.md](08-01-constraints-on-data.md) | 8.1 | Constraints on Data |
| [08-02-hierarchy-of-constraints.md](08-02-hierarchy-of-constraints.md) | 8.2 | Hierarchy of Constraints |
| [08-03-constraint-enforcement-model.md](08-03-constraint-enforcement-model.md) | 8.3 | Constraint Enforcement Model |
| [08-03-01-payload-parsing.md](08-03-01-payload-parsing.md) | 8.3.1 | Payload Parsing |
| [08-03-02-netconf-edit-config-processing.md](08-03-02-netconf-edit-config-processing.md) | 8.3.2 | NETCONF <edit-config> Processing |
| [08-03-03-validation.md](08-03-03-validation.md) | 8.3.3 | Validation |
| [09-built-in-types.md](09-built-in-types.md) | 9 | Built-In Types |
| [09-01-canonical-representation.md](09-01-canonical-representation.md) | 9.1 | Canonical Representation |
| [09-02-the-integer-built-in-types.md](09-02-the-integer-built-in-types.md) | 9.2 | The Integer Built-In Types |
| [09-02-01-lexical-representation.md](09-02-01-lexical-representation.md) | 9.2.1 | Lexical Representation |
| [09-02-02-canonical-form.md](09-02-02-canonical-form.md) | 9.2.2 | Canonical Form |
| [09-02-03-restrictions.md](09-02-03-restrictions.md) | 9.2.3 | Restrictions |
| [09-02-04-the-range-statement.md](09-02-04-the-range-statement.md) | 9.2.4 | The range Statement |
| [09-02-04-01-the-range-s-substatements.md](09-02-04-01-the-range-s-substatements.md) | 9.2.4.1 | The range's Substatements |
| [09-02-05-usage-example.md](09-02-05-usage-example.md) | 9.2.5 | Usage Example |
| [09-03-the-decimal64-built-in-type.md](09-03-the-decimal64-built-in-type.md) | 9.3 | The decimal64 Built-In Type |
| [09-03-01-lexical-representation.md](09-03-01-lexical-representation.md) | 9.3.1 | Lexical Representation |
| [09-03-02-canonical-form.md](09-03-02-canonical-form.md) | 9.3.2 | Canonical Form |
| [09-03-03-restrictions.md](09-03-03-restrictions.md) | 9.3.3 | Restrictions |
| [09-03-04-the-fraction-digits-statement.md](09-03-04-the-fraction-digits-statement.md) | 9.3.4 | The fraction-digits Statement |
| [09-03-05-usage-example.md](09-03-05-usage-example.md) | 9.3.5 | Usage Example |
| [09-04-the-string-built-in-type.md](09-04-the-string-built-in-type.md) | 9.4 | The string Built-In Type |
| [09-04-01-lexical-representation.md](09-04-01-lexical-representation.md) | 9.4.1 | Lexical Representation |
| [09-04-02-canonical-form.md](09-04-02-canonical-form.md) | 9.4.2 | Canonical Form |
| [09-04-03-restrictions.md](09-04-03-restrictions.md) | 9.4.3 | Restrictions |
| [09-04-04-the-length-statement.md](09-04-04-the-length-statement.md) | 9.4.4 | The length Statement |
| [09-04-04-01-the-length-s-substatements.md](09-04-04-01-the-length-s-substatements.md) | 9.4.4.1 | The length's Substatements |
| [09-04-05-usage-example.md](09-04-05-usage-example.md) | 9.4.5 | Usage Example |
| [09-04-06-the-pattern-statement.md](09-04-06-the-pattern-statement.md) | 9.4.6 | The pattern Statement |
| [09-04-06-01-the-pattern-s-substatements.md](09-04-06-01-the-pattern-s-substatements.md) | 9.4.6.1 | The pattern's Substatements |
| [09-04-07-usage-example.md](09-04-07-usage-example.md) | 9.4.7 | Usage Example |
| [09-05-the-boolean-built-in-type.md](09-05-the-boolean-built-in-type.md) | 9.5 | The boolean Built-In Type |
| [09-05-01-lexical-representation.md](09-05-01-lexical-representation.md) | 9.5.1 | Lexical Representation |
| [09-05-02-canonical-form.md](09-05-02-canonical-form.md) | 9.5.2 | Canonical Form |
| [09-05-03-restrictions.md](09-05-03-restrictions.md) | 9.5.3 | Restrictions |
| [09-06-the-enumeration-built-in-type.md](09-06-the-enumeration-built-in-type.md) | 9.6 | The enumeration Built-In Type |
| [09-06-01-lexical-representation.md](09-06-01-lexical-representation.md) | 9.6.1 | Lexical Representation |
| [09-06-02-canonical-form.md](09-06-02-canonical-form.md) | 9.6.2 | Canonical Form |
| [09-06-03-restrictions.md](09-06-03-restrictions.md) | 9.6.3 | Restrictions |
| [09-06-04-the-enum-statement.md](09-06-04-the-enum-statement.md) | 9.6.4 | The enum Statement |
| [09-06-04-01-the-enum-s-substatements.md](09-06-04-01-the-enum-s-substatements.md) | 9.6.4.1 | The enum's Substatements |
| [09-06-04-02-the-value-statement.md](09-06-04-02-the-value-statement.md) | 9.6.4.2 | The value Statement |
| [09-06-05-usage-example.md](09-06-05-usage-example.md) | 9.6.5 | Usage Example |
| [09-07-the-bits-built-in-type.md](09-07-the-bits-built-in-type.md) | 9.7 | The bits Built-In Type |
| [09-07-01-restrictions.md](09-07-01-restrictions.md) | 9.7.1 | Restrictions |
| [09-07-02-lexical-representation.md](09-07-02-lexical-representation.md) | 9.7.2 | Lexical Representation |
| [09-07-03-canonical-form.md](09-07-03-canonical-form.md) | 9.7.3 | Canonical Form |
| [09-07-04-the-bit-statement.md](09-07-04-the-bit-statement.md) | 9.7.4 | The bit Statement |
| [09-07-04-01-the-bit-s-substatements.md](09-07-04-01-the-bit-s-substatements.md) | 9.7.4.1 | The bit's Substatements |
| [09-07-04-02-the-position-statement.md](09-07-04-02-the-position-statement.md) | 9.7.4.2 | The position Statement |
| [09-07-05-usage-example.md](09-07-05-usage-example.md) | 9.7.5 | Usage Example |
| [09-08-the-binary-built-in-type.md](09-08-the-binary-built-in-type.md) | 9.8 | The binary Built-In Type |
| [09-08-01-restrictions.md](09-08-01-restrictions.md) | 9.8.1 | Restrictions |
| [09-08-02-lexical-representation.md](09-08-02-lexical-representation.md) | 9.8.2 | Lexical Representation |
| [09-08-03-canonical-form.md](09-08-03-canonical-form.md) | 9.8.3 | Canonical Form |
| [09-09-the-leafref-built-in-type.md](09-09-the-leafref-built-in-type.md) | 9.9 | The leafref Built-In Type |
| [09-09-01-restrictions.md](09-09-01-restrictions.md) | 9.9.1 | Restrictions |
| [09-09-02-the-path-statement.md](09-09-02-the-path-statement.md) | 9.9.2 | The path Statement |
| [09-09-03-lexical-representation.md](09-09-03-lexical-representation.md) | 9.9.3 | Lexical Representation |
| [09-09-04-canonical-form.md](09-09-04-canonical-form.md) | 9.9.4 | Canonical Form |
| [09-09-05-usage-example.md](09-09-05-usage-example.md) | 9.9.5 | Usage Example |
| [09-10-the-identityref-built-in-type.md](09-10-the-identityref-built-in-type.md) | 9.10 | The identityref Built-In Type |
| [09-10-01-restrictions.md](09-10-01-restrictions.md) | 9.10.1 | Restrictions |
| [09-10-02-the-identityref-s-base-statement.md](09-10-02-the-identityref-s-base-statement.md) | 9.10.2 | The identityref's base Statement |
| [09-10-03-lexical-representation.md](09-10-03-lexical-representation.md) | 9.10.3 | Lexical Representation |
| [09-10-04-canonical-form.md](09-10-04-canonical-form.md) | 9.10.4 | Canonical Form |
| [09-10-05-usage-example.md](09-10-05-usage-example.md) | 9.10.5 | Usage Example |
| [09-11-the-empty-built-in-type.md](09-11-the-empty-built-in-type.md) | 9.11 | The empty Built-In Type |
| [09-11-01-restrictions.md](09-11-01-restrictions.md) | 9.11.1 | Restrictions |
| [09-11-02-lexical-representation.md](09-11-02-lexical-representation.md) | 9.11.2 | Lexical Representation |
| [09-11-03-canonical-form.md](09-11-03-canonical-form.md) | 9.11.3 | Canonical Form |
| [09-11-04-usage-example.md](09-11-04-usage-example.md) | 9.11.4 | Usage Example |
| [09-12-the-union-built-in-type.md](09-12-the-union-built-in-type.md) | 9.12 | The union Built-In Type |
| [09-12-01-restrictions.md](09-12-01-restrictions.md) | 9.12.1 | Restrictions |
| [09-12-02-lexical-representation.md](09-12-02-lexical-representation.md) | 9.12.2 | Lexical Representation |
| [09-12-03-canonical-form.md](09-12-03-canonical-form.md) | 9.12.3 | Canonical Form |
| [09-13-the-instance-identifier-built-in-type.md](09-13-the-instance-identifier-built-in-type.md) | 9.13 | The instance-identifier Built-In Type |
| [09-13-01-restrictions.md](09-13-01-restrictions.md) | 9.13.1 | Restrictions |
| [09-13-02-the-require-instance-statement.md](09-13-02-the-require-instance-statement.md) | 9.13.2 | The require-instance Statement |
| [09-13-03-lexical-representation.md](09-13-03-lexical-representation.md) | 9.13.3 | Lexical Representation |
| [09-13-04-canonical-form.md](09-13-04-canonical-form.md) | 9.13.4 | Canonical Form |
| [09-13-05-usage-example.md](09-13-05-usage-example.md) | 9.13.5 | Usage Example |
| [10-updating-a-module.md](10-updating-a-module.md) | 10 | Updating a Module |
| [11-yin.md](11-yin.md) | 11 | YIN |
| [11-01-formal-yin-definition.md](11-01-formal-yin-definition.md) | 11.1 | Formal YIN Definition |
| [11-01-01-usage-example.md](11-01-01-usage-example.md) | 11.1.1 | Usage Example |
| [12-yang-abnf-grammar.md](12-yang-abnf-grammar.md) | 12 | YANG ABNF Grammar |
| [13-error-responses-for-yang-related-errors.md](13-error-responses-for-yang-related-errors.md) | 13 | Error Responses for YANG Related Errors |
| [13-01-error-message-for-data-that-violates-a-unique-statement.md](13-01-error-message-for-data-that-violates-a-unique-statement.md) | 13.1 | Error Message for Data That Violates a unique Statement |
| [13-02-error-message-for-data-that-violates-a-max-elements-statement.md](13-02-error-message-for-data-that-violates-a-max-elements-statement.md) | 13.2 | Error Message for Data That Violates a max-elements Statement |
| [13-03-error-message-for-data-that-violates-a-min-elements-statement.md](13-03-error-message-for-data-that-violates-a-min-elements-statement.md) | 13.3 | Error Message for Data That Violates a min-elements Statement |
| [13-04-error-message-for-data-that-violates-a-must-statement.md](13-04-error-message-for-data-that-violates-a-must-statement.md) | 13.4 | Error Message for Data That Violates a must Statement |
| [13-05-error-message-for-data-that-violates-a-require-instance-statement.md](13-05-error-message-for-data-that-violates-a-require-instance-statement.md) | 13.5 | Error Message for Data That Violates a require-instance Statement |
| [13-06-error-message-for-data-that-does-not-match-a-leafref-type.md](13-06-error-message-for-data-that-does-not-match-a-leafref-type.md) | 13.6 | Error Message for Data That Does Not Match a leafref Type |
| [13-07-error-message-for-data-that-violates-a-mandatory-choice-statement.md](13-07-error-message-for-data-that-violates-a-mandatory-choice-statement.md) | 13.7 | Error Message for Data That Violates a mandatory choice Statement |
| [13-08-error-message-for-the-insert-operation.md](13-08-error-message-for-the-insert-operation.md) | 13.8 | Error Message for the \"insert\" Operation |
| [14-iana-considerations.md](14-iana-considerations.md) | 14 | IANA Considerations |
| [14-01-media-type-application-yang.md](14-01-media-type-application-yang.md) | 14.1 | Media type application/yang |
| [14-02-media-type-application-yin-xml.md](14-02-media-type-application-yin-xml.md) | 14.2 | Media type application/yin+xml |
| [15-security-considerations.md](15-security-considerations.md) | 15 | Security Considerations |
| [16-contributors.md](16-contributors.md) | 16 | Contributors |
| [17-acknowledgements.md](17-acknowledgements.md) | 17 | Acknowledgements |
| [18-references.md](18-references.md) | 18 | References |
| [18-01-normative-references.md](18-01-normative-references.md) | 18.1 | Normative References |
| [18-02-informative-references.md](18-02-informative-references.md) | 18.2 | Informative References |
