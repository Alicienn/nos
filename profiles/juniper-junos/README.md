# Junos profile

This profile describes the NETCONF settings used by NOS for a Junos device. NETCONF over SSH uses
port 830. The profile requests models from the device with `get-schema` and keeps no Juniper YANG
modules in the repository.

Writes use the `candidate` datastore and the candidate commit strategy. The conformance fragments in
`fragments/` are project-authored configuration examples, independent of vendor model files. Check
operation support against the target software release before use.
