# Transactions with adapters

NOS changes several devices in one transaction: NETCONF devices and adapter devices together. This
page explains what happens, what each adapter guarantees, and what the report tells you. If you
write an adapter, it also tells you what `prepare`, `commit`, `abort` and `revert` are used for.

See [writing-an-adapter.md](writing-an-adapter.md) for how to declare your guarantee.

## 1. The three guarantees

NOS computes the guarantee of an adapter from its `describe` answer:

| `atomic_commit` | `rollback` | Guarantee | Report label |
|---|---|---|---|
| `true` | any | `TwoPhase` | `transactional` |
| `false` | `NATIVE` | `Revertible(Native)` | `revertible (native)` |
| `false` | `SNAPSHOT_RESTORE` | `Revertible(SnapshotRestore)` | `revertible (snapshot_restore)` |
| `false` | `INVERSE_COMMANDS` | `Revertible(InverseCommands)` | `revertible (inverse_commands)` |
| `false` | `NONE` | `BestEffort` | `best-effort` |

- **`TwoPhase`**: `prepare` leaves a plan that `commit` applies atomically, or that `abort` drops.
  Nothing is visible on the device until `commit`. A device that was committed can still be undone
  with `revert` if another device fails afterwards.
- **`Revertible`**: `commit` is not atomic, but the adapter can undo it with `revert`. The strategy
  says how: a native checkpoint, a restored snapshot, or inverse commands for the steps that were
  applied.
- **`BestEffort`**: no atomic commit and no way back. NOS can send the change, and nothing more. A
  transaction that includes such a device is **refused** (`BestEffortRefused`, effect `Unchanged`)
  unless the server configuration sets `adapters.allow_best_effort: true`. When it is allowed, the
  plan carries an explicit warning and the report says `best-effort`.

## 2. What happens in a mixed transaction

1. **Plan.** For each device, NOS computes the difference between the stored copy and the wanted
   configuration. For an adapter device it calls `prepare` with `dry_run = true` and shows the native
   steps and warnings, without any effect. A `best-effort` device is refused here unless allowed.
2. **Locks and checks.** NOS takes a lock on each device, in a fixed order, so that two
   transactions cannot block each other. For each adapter device it checks that the device is still
   in sync with the stored copy (the stored fingerprint, or a full comparison for an adapter without
   a cheap fingerprint). A device that changed outside NOS stops the transaction before anything is
   changed (`ExternalOutOfSync`, effect `Unchanged`).
3. **Start marker.** NOS writes a marker for **all** devices (NETCONF and adapters) in the store.
4. **Prepare everywhere, in parallel.** Adapters get `prepare` with `dry_run = false`; NETCONF devices
   get their candidate edit. If **any** device fails here, NOS calls `abort` on the adapters that
   were prepared, discards the NETCONF candidates, closes the marker and reports the error. Nothing
   changed.
5. **Decide and commit, hardest to undo last.** NOS commits in this order: NETCONF devices with a
   candidate datastore, then adapters by rising difficulty to undo: `TwoPhase` (0), `Revertible`
   with `native` (1), `snapshot_restore` (2) and `inverse_commands` (3), then `best-effort` (5). Ties
   are broken by device name. The device that is hardest to undo goes last, so that if it fails, there
   is nothing to undo for it.
6. **On a failure during commit,** NOS calls `abort` on what was not yet committed and `revert` on
   what was committed, in **reverse** commit order. It continues even if one revert fails, and marks
   that device unresolved.
7. **Read back and store.** After all commits, NOS reads the fingerprint (or the configuration) of
   each adapter device. It writes the new copies of all devices and the stored fingerprints
   (`adapter/fingerprint/<device>`) in **one single** commit of the store, then closes the marker.

`abort` and `revert` must be idempotent, because NOS may call them again after a crash or an error.

## 3. The report

The report of a transaction names, per device, the guarantee label and the effect of any failure on
the device:

- `Unchanged`: the device was not changed (or was changed and fully restored).
- `Modified`: the device was changed and could not be restored.
- `Uncertain`: NOS does not know (a timeout or a crash while writing).

The plan view (`transaction plan`) shows each device with its guarantee and its native steps; a step
marked `sensitive` is shown as `***`. A `best-effort` device carries a warning line in the plan.

### Table of failures

| What fails | When | Effect on each device | What NOS does |
|---|---|---|---|
| A NETCONF device rejects its edit | Prepare | All `Unchanged` | `abort` on the adapters, nothing stored |
| An adapter fails `prepare` | Prepare | All `Unchanged` | NETCONF candidates discarded, other adapters aborted; the error names the device |
| A `Revertible` adapter fails `commit` with effect `Unchanged` after a NETCONF device was committed | Commit | The adapter `Unchanged`; the NETCONF device restored | NETCONF change undone, the store is untouched |
| A `best-effort` adapter (last) times out in `commit` after others were committed | Commit | The adapter `Uncertain`; the others restored | `revert` of the committed adapters, no revert for the `best-effort` one, its marker stays open |
| An adapter fails `revert` | Undo | That device `Uncertain` or `Modified`; the others restored if their reverts succeed | The other reverts go on; that device is unresolved and its marker stays open |
| The adapter process is killed during `prepare` | Prepare | `Unchanged` | The supervisor restarts it; the transaction ends cleanly |
| The adapter process is killed during `commit` | Commit | `Uncertain` | The others are restored; run `check-sync` / `sync-from` for that device |
| NOS stops between two commits | Commit or store | Depends on the device | See section 5 |

## 4. Which delivered adapter gives which guarantee

| Adapter | Guarantee | Why |
|---|---|---|
| `example` (Python example, in memory) | `transactional` | It declares `atomic_commit` and snapshot restore; the state is a copy in memory that can be dropped |
| `snmp` | `revertible (inverse_commands)` | SNMP has no atomic transaction across several `SET` requests. `prepare` reads the old values; `revert` writes them back |
| `rest`, mapping `rollback: inverse` (default) | `revertible (inverse_commands)` | Created resources are deleted and changed ones are put back from the value read by `prepare` |
| `rest`, mapping `rollback: snapshot` | `revertible (snapshot_restore)` | The service restores a whole object |
| `rest`, mapping `rollback: none` | `best-effort` | Nothing is undone |
| Built-in `cli`, declaration with `commit` lines | `transactional` | The device has a native validate and commit, and an abort |
| Built-in `cli`, declaration with `inverse` templates | `revertible (inverse_commands)` | The inverse lines of the applied commands are sent in reverse order |
| Built-in `cli`, declaration with neither | `best-effort` | No way back |
| Built-in `tl1` | `revertible (inverse_commands)` | TL1 has no transaction; inverse commands are computed at `prepare` |
| Built-in `restconf`, all devices support YANG-patch | `transactional` | All edits leave in one atomic request |
| Built-in `restconf`, otherwise | `revertible (inverse_commands)` | One request per edit; inverse requests undo them |

For the built-in `cli` adapter, one adapter process serves all its devices and declares the weakest
guarantee among them. The REST adapter takes its rollback from the mapping of the device.

## 5. After a crash

If NOS stops during a transaction, the start marker stays open. At the next start NOS looks at each
unfinished device.

For an adapter device NOS reads the fingerprint (or the configuration if the adapter has no
fingerprint) through the adapter and compares it with the stored one:

- **Equal:** the device did not change. NOS closes the marker as already copied.
- **Different, unreadable, or no stored fingerprint:** the device is left **`ToResolve`**, the
  marker stays open, and **nothing is guessed** and nothing is written to the device. The
  operator reads the device with `equipement <id> sync-from`, or acknowledges it.

Limit: NOS does not recognize a device that already holds the **new** target. The fingerprint of
the target is not recorded in the start marker, so a device that was fully committed before the crash
also stays `ToResolve`. This is the safe side: it asks for a human look rather than a guess.

An adapter that supports the fingerprint, and that returns a stable value (the same configuration
gives the same fingerprint), makes recovery more useful.

## 6. What this means for adapter authors

- Make `prepare` free of visible effects and make `dry_run` store nothing.
- Make `commit` apply the steps that `prepare` returned.
- Make `abort` and `revert` idempotent.
- Return an honest effect on every fault after a write. A timeout while writing is `Uncertain`.
- Make the fingerprint follow the configuration: it must change after a commit and return to its old
  value after a revert. The conformance kit checks this.
- Choose the strongest guarantee you can really keep. Do not declare `atomic_commit` for a device
  that applies the changes as it receives them.
- A leaf that the device never shows makes the read-back differ from the wanted configuration,
  unless the model marks the leaf as sensitive (type `crypt-hash`, or the extension
  `nacm:default-deny-all`). NOS then ignores the missing leaf, as NSO does for a write-only
  secret, and the secret is not kept in the stored copy. Any other difference, or a sensitive
  leaf that comes back with another value, still fails the commit.
