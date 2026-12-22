# Persistent protection and settlement state

**Scope.** Roadmap 3.21 commits the pending state of
[cooperative protection](cooperative-protection.md) on the isolated
successor. It persists the state of the [2.14 admission gate](protection-evidence.md)
and the pending settlement bookkeeping in isolated storage, retires each
row once it can no longer affect a decision, and publishes everything
atomically. The [fixture](protection-persistence-vectors.md) and
[store tests](../../tests/protection/ProtectionStoreTests.cpp) prove the
rules below.

Nothing here pays, mints or counts supply. A pending lot is a
non-spendable record of an entitlement for Phase 6, payments stay
disabled and `settle()` still throws. No node service, peer message,
block producer, signer or RPC opens this store, so the
[3.6](../roadmap.md) publication barrier and the [3.14](../operations/certified-block-alarms.md)
alarm barrier of the V1 node are unchanged. The store applies the same
rule to itself: an uncertain publication blocks it until it reopens from a
complete version.

## Committed tables

Every table is a [DomainTree](../../include/core/DomainTree.hpp) of
canonical rows. The ledger root is `H("PROT/LEDGER-ROOT", for each table
by name: str(name) || tree_root || u64(rows))`.

| 3.21 category | Tables |
| --- | --- |
| Demand and audit cursors, budget sources | `meta` (registry sequence, retained counts, deadline cursor, settlement totals), `slot-rules` |
| Assignments and original work IDs across aggregates and retries | `assignments` with the complete record, `needs` with rounds, attempts and live count, `slot-jobs`, `lanes` |
| Accepted work and coverage | `challenges`, `seals`, `deliveries`, `coverage`, `disputes`, `outcomes` |
| Open cycles and deadlines | `sessions` with every cycle, its memoized final status and assignment count, `requests`, `waiting`, `waiting-queue`, `deadlines` |
| Dormant needs, review slots and rounds | `needs` |
| Consumed keys and identities | `accepted`, `enrollments`, `enrollment-keys`, `enrollment-beneficiaries`, `enrollment-sequences`, `request-sequences`, `session-beneficiaries`, `recovery-keys` |
| Service status and effective heights | `pauses`, `paused-bindings`, `pause-decisions`, `open-pause-decisions` |
| Protocol archive roots, operator positions, handovers and recovery records | `packages`, `package-bindings`, `package-events`, `holders`, `recoveries` |
| Eligible totals and pending redistributions | `summaries`, `slots`, `obligations` |
| Fractional credits, paid identities and settlement cursors | `carries`, `paid-identities`, `receipts`, `pending-lots`, `hashes` (transcript and last settled credit) |

A table caches the rows touched at one height, records which rows
changed and writes only those into its tree. Indexes replace every scan
of the 2.14 gate: work keys to enrollments, beneficiaries to sessions,
verifier bindings to their pause height and bindings to their open pause
decision. The waiting queue is one row of at most 64 live requests.

## Pending settlement

A final summary memoizes the final status of each weighted cycle and
records what each identity still owes: the base and the supplement in
accounting subdivisions. An accepted CREDIT consumes its identities,
appends its subdivisions to the beneficiary's carry and takes whole units
oldest source first in groups of 100, leaving at most 99 subdivisions
attached to their sources. Its receipt lists the consumed sources, the
remaining carry and, for at least one whole unit, a pending lot
`H("PROT/PENDING-LOT", credit_id)`. The `pending-units` counter is not
supply. A slot settles when its final summary exists and every weighted
cycle failed, owes nothing, or has consumed what it owes.

## Retention

Deadlines are kept in buckets of one minute of header time. Before the
first record of each height, and at heights without records, the gate
processes the buckets of past minutes in insertion order. It stops after
512 changed rows, 4,096 entries or 1,440 minutes, and resumes at the next
height. Every entry rechecks its row and reschedules itself when the row
is not yet retirable. No retirement scans participants or history.

| Rows | Retired |
| --- | --- |
| A settled slot with its assignments, challenges, seals, deliveries, coverage, disputes, outcomes, lanes, summary, paid identities and record IDs | 3,600 s after it settled |
| A session, and a cycle other than the last | 3,600 s after it ended once none of its assignments remains |
| A request with its SESSION-START ID | 3,600 s after its expiry |
| An enrollment with its key index entry; the beneficiary's sequences with its last enrollment | 30 days after its expiry |
| A need, consumed or dormant | 129,600 slices after its original trigger, once no assignment remains |
| A recovery record; a recovery key | 90 days after admission; 3,600 s after its anchor window |
| A pause decision; a PAUSE or HANDOVER record ID | at its effective height once 3,600 s passed; after 3,600 s |
| Packages, bindings, events, holders, approved pauses | never: their number follows protocol upgrades and archive positions |
| Receipts, pending lots and fractional carry | never before Phase 6: they are outstanding obligations |

A retired row can only change the code of a record that is refused
anyway. The final status of a cycle is memoized before any of its slots
retires, so later credits of the same cycle decide as before. An
assignment more than 129,600 slices after its original trigger is
`OUTSIDE_WINDOW`, so a retired consumed need cannot reopen. Profile 1
assignments already follow their trigger within 120 slots.

## Resource bounds

Admission halts before a table could grow without limit: `LIMIT` at
65,536 retained enrollments, at 1,024 retained sessions for a new start
and at 256 retained cycles for any start. These bounds never bind the
eight lanes of the 1.18 profile, whose steady state keeps a few hours of
cycles, and they stop growth when settlement stalls. The 1.18 bound of
32 outstanding cycle records belongs to the 6.11 settlement queue.

Rows written at a height are those of its records plus at most 512
retirement rows and one retirement entry. Memory holds the rows touched at
the current height and the tree nodes loaded since the last refresh. The
store replaces every tree by its lazily loaded persisted copy every 64
publications. Proofs follow one path of at most 256 branches.

## Publication

The store keeps one append-only page file per generation and two
manifest slots. Publishing a height:

1. Write the rows changed at the height into their trees.
2. Append the new tree nodes to the page file, then flush and sync it.
3. Write the inactive manifest slot through a synced temporary file and a
   write-through rename. It holds the context digest, a sequence number,
   the height, the transcript, the ledger root, the generation, the page
   end and every table's root page and row count, under the checksum
   `H("PROT/STORE-MANIFEST", body)`.

The manifest is the only commit point, so receipts, supply counters,
lots, indexes and state appear together. A batch applies several heights
and publishes once. Compaction writes the live nodes into a new
generation, publishes its manifest and then removes the previous file.

Opening selects the valid manifest with the highest sequence, truncates
pages appended after it, removes unreachable generations, restores every
table lazily and requires the row counts, root, transcript and height of
the manifest. Damaged manifests, a foreign context, missing or short pages
or a different root block the store. A store with no manifest is empty and
discards pages of an interrupted first publication.

## Checkpoints

A checkpoint is `"NODO" || u16(0x50FE) || u16(1) || context_digest ||
u8(has_height) || u64(height) || transcript || ledger_root ||
u32(tables) || (str(name) || u64(rows) || (str(key) || str(value)) sorted
by key)* sorted by name || checksum`, with `H("PROT/STORE-CHECKPOINT",
body)`. It holds every retained row, so every outstanding obligation,
paid identity, carry, receipt and pending lot travels with it. Restoring
rebuilds each tree, requires the root, transcript and height and
publishes the first manifest in a new directory.

## Evidence

The [store tests](../../tests/protection/ProtectionStoreTests.cpp)
replay the [fixture](protection-persistence-vectors.md) and every 2.14
scenario. They compare:

- genesis replay with one publication per height;
- a checkpoint taken mid-hour plus the suffix;
- batches of 97 heights with a compaction halfway;
- restarts mid-hour, between credits and around every jump.

All of them give one root and transcript, and two runs write identical
files. Interruptions at every append, flush, write, sync, rename,
truncation and removal of a credit-heavy publication, a retirement-heavy
height and a compaction, and during the recovery that follows, reopen at
the previous or the new version and converge. Persistence of the V1
node and live settlement are outside this store.

## Implementation boundary

The [committed tables](../../src/protection/ProtectionLedgerTables.hpp),
[gate](../../src/protection/ProtectionEvidenceGate.cpp) and
[store](../../src/protection/ProtectionStore.cpp) serve the isolated
successor's tests. Since 3.22 the row codec and the page and manifest
engine are [shared](../../src/ledger/PagedLedger.cpp) with the
[funding store](funding-persistence.md), which commits these tables
together with the funding books. The bytes and decisions of this store are
unchanged. Transport to ordinary devices remains in 5.11, real
service proofs in 6.4, settlement and issuance in 6.11–6.14, migration in
7.1 and qualification in 9A–10.
