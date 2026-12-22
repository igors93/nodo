# Persistent restricted principal and funding obligations

**Scope.** Roadmap 3.22 commits the [2.15 funding books](funding-evidence.md)
of the [1.19 reference profile](genesis-funding.md) on the isolated
successor. One store holds them together with the
[3.21 protection state](protection-persistence.md) and publishes both
atomically. The [fixture](funding-persistence-vectors.md) and the
[store tests](../../tests/funding/FundingStoreTests.cpp) prove the rules
below.

Nothing here pays, spends or activates the economy. `kFundingPaymentsEnabled`
stays false, and nothing can spend an output lot before roadmap 6.12–6.14.
No node service, peer message, block producer, signer or RPC opens the
store. [Fixed-function V1](protocol-v1.md), its bytes, registries and
replay are unchanged, and the funding prefix stays closed to every other
decoder. The admission invariant, reservation timing against chain
time, the treasury ceiling and the settlement queues remain in
6.12–6.14.

## Committed tables

The books keep every entry in committed [DomainTree](../../include/core/DomainTree.hpp)
tables, using the [committed rows](../../src/ledger/CommittedRows.hpp) of
3.21. A height writes only the rows its records change. The funding ledger
root is `H("FUND/LEDGER-ROOT", for each table by name: str(name) ||
tree_root || u64(rows))`. The store root is `H("FUND/STORE-ROOT",
protection_ledger_root || funding_ledger_root)`, and the store transcript
is `H("FUND/STORE-TRANSCRIPT", protection_transcript || funding_transcript)`.

| 3.22 item | Tables and rows |
| --- | --- |
| Original allocation | `funding-allocation`: the 51 genesis lots, written once |
| Remaining reserves, founding principal and creator lock | `funding-locks`: one row per restricted lot (2 reserves, the creator lock and 24 founding stakes) with origin, original principal, released principal, slashes and withdrawal sequence |
| Clock and paid installment index | `funding-state`: clock ID, height, last day, paid counts and pending tests; `funding-installments`: per paid installment its release, coverage test, height, amount and lot |
| Stake snapshots | `funding-tests`: per coverage test its outcome, installment, day and the frozen weights and set roots it was decided against |
| Window limits | `funding-limits`: per service and year the reserved total and interval count, at most the annual ceiling; `funding-windows`: the interval occupancy |
| Pending source obligations | `funding-sources`: per reservation authorization or aggregate its service, year, epoch, reserved and consumed amounts |
| Fractional carry | The 3.21 `carries` table in the same store: protection carry in subdivisions, attached to its sources |
| Consumed IDs | `funding-accepted` (record IDs), `funding-credits` (debited credits), `funding-evidence` (burned slashing evidence), with installment indexes and withdrawal sequences in their rows |
| Credits, burns, receipts and supply | `funding-lots`: the non-spendable lot of each release and debit; `funding-receipts`: one receipt per release, debit and slash with its principal, issuance, burn, sources and the supply after it; `funding-state`: supply, issuance per service and burns |

Every 2.15 decision is unchanged. The 2.15 vectors run against the
table-backed books in C++ and against the independent checker.

### Interval occupancy

Disjointness is checked per service and year by underlying interval, even
across rule versions. Each service year is a segment tree over the
seconds `[0, 2^25)`. A reservation of `[a, b)` marks its canonical nodes
full and their ancestors partial. It overlaps an accepted interval exactly
when one of its canonical nodes is marked or one of their ancestors is
full. A reservation reads and writes at most 48 canonical nodes and 49
ancestors, whatever the history.

## Burns and supply

Roadmap 3.22 adds the `SLASH` record (kind 10, cap 512) to the
[funding codec](funding-evidence.md#records-after-genesis): `post,
height:u64, lot:hash, amount:u64, evidence:hash`. It is
`UNKNOWN_REFERENCE` unless the lot is a founding stake, `REPLAYED` once its
evidence has burned, and `INCONSISTENT` unless the amount fits the
restricted remainder `p - s - w`. Acceptance adds the amount to the
lot's slashes, burns it from supply and records a receipt. A burn never
raises a withdrawal limit.

The books keep live supply `S = G + minted - burned`. Restricted principal
is the two reserves, the unreleased grant and every founding remainder
`p - s - w`. Liquid principal is the operating lots, every released
installment, withdrawal and reserve debit, and all issuance. Every
publication requires `restricted + liquid = S`, and requires the burns to
equal the founding slashes. A debit that would take `S` above `2^63-1`
is `INCONSISTENT`. An authenticated 2.15 checkpoint states its prior
issuance (`minted`) and slashes, so a continuation starts from the same
totals.

## Height binding and rule schedule

The store applies the records of each finalized height in order,
protection records first. A funding record carried at height `h` uses the
rule hash in force at `h`. After `DUPLICATE`, a record whose own height
differs from `h` is `INCONSISTENT`, so a later clock or debit cannot be
applied early. Heights never decrease.

Rule activations are configured by height. The books record each
activation they reach. A store reopened with a schedule that differs at
or below its height is blocked, while activations above it are accepted.
After an activation, records under the previous rule hash are
`WRONG_NETWORK`. Reserved authorizations keep their original terms. A
debit under the new rules may consume a source reserved under the old
ones, and a new reservation overlapping an old interval is a `CONFLICT`.
Restoring, importing and upgrading never allocate: any GENESIS stays a
`CONFLICT`.

## Checks before signing

The books are checked before every publication, the point where a
signer would sign the root. A failure blocks the store and publishes
nothing. Each check covers:

- the original allocation, row for row against the verified genesis;
- every restricted lock present, with its origin and original principal,
  and released principal plus slashes within that principal;
- the creator lock equal to `limit(grant, k)` for the paid count `k`;
- each founding withdrawal within `limit(p, last_day)`;
- the clock's last day derived from its height, the paid counts bounded
  and consistent, the clock record consumed, and the clock not above the
  books;
- one installment row per installment paid since the base, the last with
  its exact amount and covered test;
- pending tests above the clock;
- the start equal to the configured genesis or checkpoint, and
  conservation of supply;
- the consumed-ID count, and the reached rule activations.

Opening and restoring also run the full check. It walks every
installment and its receipt, and every stake snapshot against the
authenticated headers. It holds window totals below the annual ceilings,
matches them to the pending sources and keeps consumption within each
source. It also reconciles released installments, withdrawals, reserve
debits, issuance and burns with their receipts since the base. A locally
consistent pair of forged counters therefore fails, for example paid
installments without their index.

A checkpoint is restored only under a root obtained independently, and
then passes the full check. A forged checkpoint fails even when its
forger supplies the matching root.

## Publication

Both stores use the [paged engine](../../src/ledger/PagedLedger.cpp)
taken from 3.21: one append-only page file per generation and two
manifest slots, written last through a synced temporary file and a rename.
The funding manifest uses the magic `NODOFMAN` and the checksum
`H("FUND/STORE-MANIFEST", body)`. It names the context `H("FUND/STORE-CONTEXT",
genesis_id || protection_context_digest || u8(has_base) || base)`, where
`base` is the checkpoint clock, both reserves, prior issuance and every
founding lot state. The fault-hook steps are `funding.append`,
`funding.flush` and `funding.truncate`, besides those of the
[atomic file](../architecture/storage-and-reload.md).

Every credit, burn, receipt, carry change and supply counter of a
height is therefore visible together with the lock state, or not at all.
A batch publishes several heights once. Compaction writes the live pages
into a new generation and removes the previous one. Checkpoints are `"NODO"
|| u16(0x51FE) || u16(1)` followed by the context, height, transcript,
root and every row of both ledgers, under `H("FUND/STORE-CHECKPOINT",
body)`. Recovery follows [3.21](protection-persistence.md#publication).

## Resource bounds

A height writes the rows of its records and the 3.21 retirement budget.
Each funding record writes at most 160 rows: a reservation touches at
most 97 window nodes and a debit at most 100 sources. Funding rows grow
only with accepted records, at most 75 mandatory records per block under
the [2.15 capacity check](funding-evidence.md#encoded-lengths-and-capacity).
They are retained, because receipts, output lots, sources, tests and
installments are outstanding obligations and history until Phase 6
defines settlement and expiry. Proofs follow one path of the committed
trees.

## Evidence

The [store tests](../../tests/funding/FundingStoreTests.cpp) replay both
[fixtures](funding-persistence-vectors.md). Every decision, transcript,
reserve, lock, supply total, receipt and lot matches the independent
checker, and the plain books reach the same committed root. The tests
also compare:

- full replay from the genesis and from the authenticated base;
- restarts at every boundary height;
- batch import with a compaction (the pruning of superseded pages);
- checkpoints at a protection credit boundary, the year boundary and
  just before the first installment, restored under their authenticated
  root;
- an upgrade learned before its activation;
- two runs, byte for byte.

They interrupt every append, flush, write, sync, rename, truncation and
removal at a protection credit height and at the depletion of the
protection reserve. They do the same at the year boundary, where the
validator reserve depletes, at the first creator installment, and in a
compaction. They then interrupt the recovery once. The reopened store
holds the previous or the new version and converges. Missing locks,
forged progress, an altered allocation, unconserved supply, a lost
installment, a restored reserve and a forged stake snapshot are refused
before publication or on restore.

## Implementation boundary

The [committed funding tables](../../src/funding/FundingLedgerTables.hpp),
[books](../../src/funding/FundingVerifier.cpp) and
[store](../../src/funding/FundingStore.cpp) serve the isolated
successor's tests. Settlement and issuance remain in 6.12–6.14, migration
in 7.1, governance and release tests in 7.9 and 8.9, and qualification
in 9A–10.
