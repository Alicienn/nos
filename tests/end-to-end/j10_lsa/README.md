# J10: layered service architecture

These scenarios exercise one NOS node above two NOS nodes with project-authored simulator devices beneath
them. The checked-in topology is `testbed/topologies/j10-lsa.clab.yml`; runtime inputs are supplied by the operator.

Configure the required endpoints, then run the YAML scenarios in order
with `cargo run -q -p nos-testkit --bin nos-scenario -- tests/end-to-end/j10_lsa/<file>.yaml`. Use the
local `env.sh`, `verifier.sh`, and `arreter.sh` helpers for the corresponding lab operations. Runtime
credentials and generated keys stay outside the public repository.

Without a configured lab, run the static scenario check:

```sh
cargo run -p nos-testkit --bin nos-scenario -- --verify tests/end-to-end/j10_lsa
```

A complete run starts from a fresh testbed because the top node numbers queue entries from one.
