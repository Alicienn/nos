# Provenance of the protobuf contract

`gnmi.proto` is a minimal definition of the gNMI protocol, written independently from
the gNMI API published by OpenConfig under the Apache 2.0 license. The field numbers and types,
in particular those of Subscribe, were verified on 2026-11-13.

The file does not reproduce any comment from the specification. It contains only the messages
used by `nos-testkit`; the numbers kept are those of the published protocol to ensure
interoperability on the wire. Any extension must keep these numbers and never reuse
a number that is absent or reserved.
