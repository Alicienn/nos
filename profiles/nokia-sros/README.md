# Nokia SR OS profile

This profile describes the NETCONF settings used by NOS for a Nokia SR OS device. It requests the
device YANG library with `get-schema`, beginning with `nokia-conf`, and reads configuration beneath
`/nokia-conf:configure`.

Writes use the `candidate` datastore with a lock, `merge`, validation when the device advertises
`:validate`, and a commit. The profile declares `delete` for removals. Confirm these operations and
default handling against the target software release before using the profile in production.

The conformance fragments are small project-authored examples. No vendor YANG modules are included.
