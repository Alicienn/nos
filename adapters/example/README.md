# example-system adapter

A small NOS southbound adapter that serves an invented, in-memory system. It exists to show how
to build an adapter with the Python SDK (`adapters/sdk-python`, package `nos_adapter`) and to
give the conformance kit something to run against. It talks only to the in-process simulator.

## What it models

The YANG module `yang/example-system.yang` (module `example-system`) describes:

- `/system/hostname` and `/system/location` (strings);
- `/system/interface[name]` with `mtu` (68..9216) and `enabled`;
- the action `/system/reset-counters`, whose output leaf `counters-cleared` counts the cleared counters;
- read-only state under `/system-state` (`uptime-seconds`, `in-packets`, `out-packets`).

Capabilities declared in `describe`: atomic commit, rollback by snapshot restore, a fingerprint
that is a hash of the configuration, notifications, state data and actions.

## Run it

NOS starts the adapter itself from `adapter.yaml` and gives it two environment variables:
`NOS_ADAPTER_SOCKET` (Unix socket path) and `NOS_ADAPTER_TOKEN` (shared token). To start it by
hand:

    NOS_ADAPTER_SOCKET=/tmp/example.sock NOS_ADAPTER_TOKEN=$(python3 -c 'import secrets;print(secrets.token_hex(32))') \
        adapters/example/bin/nos-example-adapter

If either variable is missing the process exits with code 2. It stops on SIGTERM, closing every
connected device first.

## Test it

    python3 -m pytest -q adapters/example/tests

The tests use `nos_adapter.testing.AdapterHarness` (a NOS-like client over a real Unix socket)
and `nos_adapter.conformance.run`.

## Adapt it to a real system

1. Copy this directory and rename the package, `adapter.yaml` and the YANG module.
2. Replace the in-memory `FakeDevice` with a client of your system, in `connect`.
3. Keep `prepare` free of visible effects: validate and plan only, apply in `commit`.
4. Return configuration as RFC 7951 JSON with module-qualified top-level names.
5. Never put a credential in a log, a fault message or a plan step.
6. Run `nos_adapter.conformance.run` against your adapter until it reports no failure.
