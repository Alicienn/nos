# nos-lower profile

This profile lets an upper NOS drive a lower NOS like an ordinary NETCONF device
(contract WP1001, section 3). The profile recognises a node whose `<hello>` advertises a capability
`urn:nos:params:xml:ns:yang:nos-lsa*`. The models are requested from the node with `get-schema`.

Model selection: the upper node keeps only the lower node's service models, listed in `departure`
(here the pattern `example-rfs-*`, a name invented for the tests). The lower node's internal modules (`tailf-*`,
`nos-*`, `ietf-*`) are in `exclude`: they are not implemented by the upper node but are still
resolved as import-only modules. The distribution map of WP1001 (section 4) can override the
`departure` list (or `include`).

Changes target `candidate`, with a lock, validation before commit and confirmed commit.

Limits: `include` patterns to adapt to the real service models; no secret is accepted
in this file (unknown keys are rejected); not confirmed on a real lower node.

Read filter: a single filter, on the invented service container `vlan-service`, to be replaced with the roots of the real service models.
