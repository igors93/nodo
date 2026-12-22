# ADR 0014: Bounded node storage, finalized state checkpoints and Proof of Archival

**Status.** Accepted design decision. The development node can create and
verify scheduled checkpoints, full protocol snapshots and archive segment
commitments. It can restart from a locally pinned checkpoint, apply a
shared query window to both history indexes and remove selected snapshots
(3.13). The [CLI and retention guide](../development/sync-pruning-snapshots.md)
describes these operations. The [roadmap](../roadmap.md) covers isolated
recovery and replica checks in 3.17. V1 retains every local body until a
protocol with finalized provider proofs and tested archival recovery
can authorize removal (6.9 and 9B.4). Live peer retrieval remains open
(5.3 and 5.9).

[ADR 0019](adr-0019-protection-work.md) describes the work a successor
can request from protectors. [ADR 0018](adr-0018-cooperative-protection.md)
governs credit for verified contributions. The retention and recovery
requirements in this ADR still apply.

For the successor, [ADR 0023](adr-0023-hybrid-archival.md) separates
continuous bonded custody from temporary assistance and requires
verified handover. Include [historical protocol packages](protocol-archive.md)
in custody and recovery planning alongside segments and checkpoints.
Temporary caches, payments and reports of service cannot satisfy a
permanent replica requirement. The current segment prototype provides
no evidence of package recovery.

## Problem

A blockchain whose every node keeps every block forever makes the storage a
participant needs grow without bound. Nodo separates two duties that are
often confused:

1. **verifying the current state safely**; and
2. **preserving the complete history**.

A participant must be able to verify current state with bounded storage.
The network as a whole must preserve the complete history. Operators
who take custody of assigned segments must be able to demonstrate that
they can still supply them. BFT consensus retains sole authority over
finality.

## Node storage modes

Storage mode controls local retention and historical queries. Validation,
voting, synchronization and audit use the same finalized history in both
modes. A node installed at checkpoint `B` holds an authenticated header,
QC and state proof at `B`, with bodies beginning at `B + 1`. Switching
mode cannot supply an omitted prefix.

| Material or operation | `ARCHIVE` (default) | `NORMAL` |
| --- | --- | --- |
| Genesis, chain identity, current authenticated state and installed checkpoint proof | Preserve | Preserve |
| Local finalized headers, QCs, state roots, checkpoint records and archive segment commitments | Preserve all | Preserve all |
| Local bodies, records, receipts, evidence, historical validator sets and epoch reports used for replay or settlement | Preserve all | Preserve every local body and its evidence in V1 |
| Persistent block-hash and record-ID indexes | Index every local body | Keep the same physical entries for validation, recovery and audit |
| Block, transaction and transaction inclusion proof queries | All local bodies | Rolling window of local bodies plus genesis when present |
| Scheduled full checkpoint snapshots | Keep all available snapshots | Keep at least the newest configured count, the verified pruning base and the installed checkpoint |
| Derived fast-sync cache | Rotated by the cache writer | Same rotation, with eligible older cache files also removable by the planner |

The legacy name `FULL` maps to `NORMAL`. `LIGHT` selects the minimum
block window and the normal snapshot rules. It leaves validator roles
unchanged. A header-only client remains a separate design.

## Finalized state checkpoints

A checkpoint is a commitment to the complete protocol state at a height the
existing BFT consensus already finalized. **It adds no vote and no
authority.** The block hash commits the header state root, and the block's
own PRECOMMIT quorum certificate signs that hash, so the existing QC already
certifies the state root:

```text
finalized block -> canonical state -> stateRoot (in the header)
  -> block hash -> PRECOMMIT QC -> FinalizedStateCheckpoint
```

Every positive multiple of `checkpointIntervalBlocks` is a scheduled
checkpoint height. The local write follows block publication and can
fail independently. Backfill requires intact history. The QC authenticates
the block hash. Other fields, including the snapshot digest and archive
index, require local reconstruction or a trusted anchor.

[FinalizedStateCheckpoint](../../src/node/history/FinalizedStateCheckpoint.cpp)
uses [runtime binary profile](adr-0016-runtime-binary-profile.md) kind 312.
After the eight-byte prefix it writes two `u32`-length-prefixed objects,
the kind 311 checkpoint body and the kind 8 PRECOMMIT QC. Both retain
their own prefixes. The body is capped at 4,096 bytes. The entire object
is capped at 1 MiB plus 4,096 bytes.

The following fields occur in order after the body prefix. Network name,
chain ID and protocol version are length-prefixed strings. Height, epoch,
segment count and previous height are `u64`. Block time is `i64`.
All roots, digests, hashes and the genesis and history-parameter IDs are
raw 32-byte values. The previous checkpoint ID uses a one-byte presence
flag and, when present, a 32-byte hash. The metered profile ends the body
with the length-prefixed canonical block header. Bootstrap needs this
header to verify the parent resource commitments for the next block.

```text
networkName, chainId, genesisConfigId, protocolVersion, historyParametersId,
height, epoch, blockHash, previousBlockHash, blockTimestamp,
stateRoot, accountsRoot, validatorSetRoot, nextValidatorSetRoot,
consensusContextDigest, snapshotDigest,
archiveSealedSegmentCount, archiveIndexRoot,
previousCheckpointHeight, previousCheckpointId, [blockHeader]
```

- `stateRoot` commits accounts and the [protocol domains](../../src/node/ProtocolDomainCodec.cpp)
  for supply, burns, staking, validators, validator weights, slashing and
  governance. `accountsRoot` alone does not prove the path to the block's
  state root. The current development profile requires the authenticated
  [coin-lot ledger](../economics/coin-lots.md). The snapshot digest
  binds validator scores and pending participation separately.
- `validatorSetRoot` identifies the frozen set for the height. It must
  match the QC's set root. `nextValidatorSetRoot` is the deterministic
  projection for the next height.
- `consensusContextDigest` commits the validator-set history window carried
  by the snapshot (below).
- `snapshotDigest` is the chunked Merkle root of the snapshot encoding.
- `archiveIndexRoot` commits every sealed archive segment commitment.
- `historyParametersId` binds the network-wide history parameters, so nodes
  with different parameters disagree on the id instead of diverging.

`checkpointId = H("HISTORY/CHECKPOINT", body)` includes the body prefix
and excludes the QC bytes. The snapshot digest in that body binds the
checkpoint round and signer bitmap. Changing the signing subset requires
a matching snapshot and changes its digest and the checkpoint ID.
Operators exchange the ID out of band as a weak-subjectivity anchor.

Checkpoint decoding checks structure, canonical bytes and consistency
with the attached QC. Identity verification checks the local network,
protocol, genesis and history parameters, the schedule, the expected
predecessor height, archive count and required quorum. Certificate
verification also needs the validator set and cryptographic context.
Local checkpoint verification can compare the predecessor ID and
archive index to stored data. The bootstrap verifier instead starts
from the supplied anchor.

[HistoryStore](../../src/node/history/HistoryStore.cpp) treats a
conflicting ID at an existing checkpoint height as a safety fault
and attempts to preserve the conflicting object separately under
`history/checkpoints/conflicts/`.

## Full protocol state snapshot

[FullProtocolStateSnapshot](../../src/node/history/FullProtocolStateSnapshot.cpp)
uses [runtime kind 324](adr-0016-runtime-binary-profile.md#continuation-snapshot-kind-324).
The checkpoint commits all four fields through `snapshotDigest`. Decoders
reject legacy kind 313 even if extra fields follow the two legacy fields.

| Field at finalized height `H` | Commitment and checks |
| --- | --- |
| `state` | `FastSyncSnapshot` with the local genesis and network identity, block hash and timestamp. Decode the accounts and all protocol domains, recompute `accountsRoot` and `stateRoot` and check stake backing. |
| `consensusWindow` | Frozen sets for `[max(1, H+1-kEvidenceMaxAgeBlocks), H+1]`. Verify epoch boundaries, `consensusContextDigest`, the QC set at `H` and the deterministic next set from committed validators and stake. |
| `epoch` | Last settled score and last eligible settled epoch per validator, plus one participation row per height of the current epoch through `H`. Check score ownership and eligibility, canonical signer bitmaps and quorum weight. The last row must match the block and its PRECOMMIT QC. |
| `archive` | Sealed segment count and roots of complete subtrees of the ordered archive index. Verify the scheduled count and reconstruct `archiveIndexRoot`. |

[EpochCheckpoint](../../src/node/EpochParticipation.cpp) retains the
block hash, round and signer bitmap needed to reproduce the original
participation evidence. A checkpoint on the last block of the epoch
still carries all 43,200 rows. The next block must contain the settlement
computed from those rows and prior scores. After checking settlement the
node updates scores and starts the new epoch. Mid-epoch recovery appends
the verified suffix to the existing rows. Scores survive an absence from
the active set. Historical rows outside the available suffix depend on the
trusted snapshot commitment. They contain no standalone voting signatures.

[ArchiveFrontier](../../src/node/history/ArchiveFrontier.cpp) extends the
same Merkle root as a complete ordered list without loading earlier
commitments. The frontier supplies neither segment contents nor evidence
of a provider replica. The V1 archive index supports up to 1,048,576
segments. An epoch field may occupy at most 60 MiB. The complete encoding
must also fit the network's `maxSnapshotBytes`.

## Bootstrap from a checkpoint

Obtain a recent `HEIGHT:CHECKPOINT_ID` independently of the source and
select the local genesis. A self-consistent history from a peer can carry
signatures made with long-unbonded stake. The PRECOMMIT QC certifies the
block hash and its state commitment. The independent pin authenticates
the additional snapshot, validator history and archive commitments.

The [bootstrap verifier](../../src/node/history/CheckpointBootstrap.cpp)
checks the exact pin, network, genesis, schedule and parameter ID. Initial
acceptance allows at most `weakSubjectivitySeconds` of age (up to 14 days)
and 300 seconds of future clock skew. The verifier checks the size and
chunked digest before decoding the snapshot, validates all four fields,
then verifies the QC against the frozen set. Every successor needs a
contiguous height and parent, its own certificate and deterministic
execution including any settlement, state root and receipts root.

`nodo checkpoint verify-bootstrap` streams consecutive local artifacts
until the first gap. Its reported tip covers only that prefix.
[`nodo checkpoint install`](../architecture/storage-and-reload.md#checkpoint-installation-and-recovery)
publishes the base alone by default. Optional `--height TIP` requires
every certified successor through `TIP` in one batch of at most four.
Only the final manifest switch exposes the installed generation.

The chunk server supplies proofs and the assembler checks them against
`snapshotDigest`. Chunks have a fixed size except for a possibly shorter
final chunk. Live peer retrieval remains in 5.3.

## Retention and pruning

### Query window and publication

[RetainedHistory](../../src/node/history/RetainedHistory.cpp) pins the
finalized tip `T` and one retention publication. Let `F` be zero for a
genesis installation or `B + 1` for a pinned checkpoint. `ARCHIVE` starts
at `F`. In `NORMAL`, let `W` be the greater of the requested block count
and the network minimum. The first height is `F` when `T <= W`, otherwise
`max(F, T - W + 1)`. Both ends are inclusive. Genesis stays queryable
when present. Installing only the checkpoint gives an empty body window.
Installing a certified suffix at the same time makes the retained part of
that suffix queryable as soon as its manifest is published.

The [finalization transaction](../architecture/storage-and-reload.md#finalized-block-persistence)
advances the tip for both indexes. A policy change at the same tip
publishes one pruning manifest under the same history writer lock.
Both operations change the logical range of the two
[persistent indexes](../architecture/storage-and-reload.md#block-and-transaction-indexes)
together. An in-flight query keeps its original range. A repeated ID
resolves to the first eligible occurrence in that range. A matching
occurrence exclusively outside the window yields `PRUNED`. Readers
distinguish a local miss, an unavailable checkpoint prefix and an index
failure as specified by the [RPC contract](../development/json-rpc-public-api.md#historical-availability).

### Physical retention

The [planner](../../src/node/history/HistoryRetentionPolicy.cpp) computes
a candidate body boundary below the **minimum** of the applicable floors.
The query window alone grants no deletion authority.

| Category | Rule |
| --- | --- |
| Genesis, network identity, protocol version, schema | Permanent |
| Checkpoint records with QCs, archive segment commitments | Permanent |
| Finalized headers and QCs | Permanent (light clients and audits) |
| Block bodies | Keep every local body in V1. The candidate range excludes the configured window and the network minimum |
| Replay base | Bodies above the verified checkpoint base stay |
| Validator settlement | Every block of the epoch whose settlement is pending |
| Governance in progress | From the creation of the oldest open proposal |
| Treasury timelocks | From the oldest approved or queued action |
| Archive availability | Require finalized proofs per segment from distinct bonded operators and verified provider recovery. A configured zero never authorizes removal |
| Validator-set history, slashing evidence | Evidence admission window (ADR 0004), carried by the snapshot window |
| Checkpoint snapshots | Protect the installed base, the verified pruning base and at least the larger of the configured count and `minimumRetainedCheckpointSnapshots` in `NORMAL` |
| Legacy fast-sync snapshots | Keep the newest cache entry and protect any legacy boundary needed by the loader when planning removals |

The pruning base is the newest checkpoint at least
`checkpointConfirmationBlocks` deep whose identity, snapshot and QC
re-verify locally. Selecting it leaves the installed replay base unchanged.
To release scheduled snapshots the engine requires a verified pruning
base and checks the scheduled snapshots against their checkpoints and
the corresponding local finalized blocks above the installed base.
Before removing an older fast-sync cache, verify the newest cache's
identity, block hash and state root against the selected tip, installed
checkpoint or local finalized block. A self-consistent cache from another
history cannot justify removal.

For a positive finalized tip `T`, the first height protected by settlement
is `T - ((T - 1) mod 43200)`. At 43,200 the node still protects heights
1–43,200. The floor moves to 43,201 only when that block finalizes the
settlement. Governance holds come from the verified pruning snapshot.
A proposal closed later can extend retention conservatively. An opening
after that checkpoint is already in the protected suffix.

The successor must additionally protect the earliest evidence needed
for an open provider challenge, an unfinished protection cycle, a pending
redistribution or an unsettled payment. These obligations can cross
validator epoch boundaries. No change to the validator settlement floor
can release that evidence early.

The candidate bound is exclusive. Zero means keep everything. A candidate
of 9 covers at most blocks 1–8, subject to archival checks. Genesis is
permanent. The effective bound in V1 is always zero. The writer rejects
any plan that marks bodies removable or supplies a nonzero safe bound.
Neither caller-supplied replica counts nor a local self-audit can change it.

### Isolated retention rehearsal

[PruningRehearsal](../../src/node/history/PruningRehearsal.cpp) reads a
separate store. It requires an independent pin at the latest confirmed
checkpoint, verifies the retained scheduled snapshots and replays the
certified suffix to the published tip. It checks the store, recovery
journals, conflicts and local finality alarm before and after processing
the proofs. It binds the result to one runtime manifest and retention
publication. Recheck the exact recovery proof and the retained snapshots
after the last response. A changed publication, pending maintenance, missing
segment history or incomplete check leaves the covered range empty.

For every segment intersecting the candidate prefix, the rehearsal checks
membership in the pinned archive index and the finalized end hash. It
reconstructs assignments from signed registrations and finalized activation
hashes, carrying provider capacity forward one segment at a time. The
latest completed challenge round must have a seed finalized after the
checkpoint. Each assigned answer must pass the signature, sample,
inclusion path, deadline and replay checks. Only distinct operator IDs
with valid answers count for that segment. A development profile with a
zero minimum exercises its full replication target.

The experiment observes response heights locally. V1 cannot establish
finalized proof inclusion, escrowed bonds or operator independence from
these observations. Its result is a measurement with no path to the
pruning journal, policy publication, rewards or physical deletion.
Provider proof and recovery checks require the separate on-chain tests
in 6.9 and 9B.4. Payment qualification follows 6.11.

### Snapshot removal and recovery

[HistoryPruningEngine](../../src/node/history/HistoryPruningEngine.cpp)
journals snapshot removals and policy-only changes. Only positive numbered
regular files under `history/snapshots/<n>.snapshot` and
`runtime/fast_sync_snapshots/<n>.fastsnap` qualify. The engine rejects
symlinks, block files, proof directories and index files even on recovery.

```text
PREPARE  durably publish journal.nodo with plan ID, targets and next manifest
DELETE   remove each authorized file durably and idempotently
COMMIT   atomically replace manifest.nodo, then durably retire the journal
```

Reload resolves the finalization boundary before pruning recovery. For
an unpublished plan, it checks chain identity, tip and prior publication,
reconstructs the pre-removal inventory and recomputes the plan against
surviving proofs. Targets and the proposed manifest must agree. If the
manifest was already committed, recovery only retires the journal so a
restored snapshot survives. Malformed or conflicting journals trigger
quarantine and fail that reload. I/O errors keep recovery retryable.
The journal hash detects local inconsistency. It cannot authenticate a
writer with access to the data directory.

[PruningTests](../../tests/node/history/PruningTests.cpp) kills the writer
after publishing each journal and manifest, after removing each scheduled
snapshot, released page and cache file, and after removing the journal.
Recovery repeats the journal directory barrier before any new removal
and the page directory barrier before publishing the new retention policy.
Windows also tests the durable retirement of each name. Restart checks the surviving files,
the published counts and the unchanged block inventory.

## Audit modes

- **Full historical audit.** `nodo chain audit` requires history and
  reports from genesis. Either storage mode can audit a complete local
  history across its RPC window boundary.
- **Checkpoint-forward audit.** `nodo checkpoint audit-suffix` verifies
  the locally installed base and subsequent finalized history. Its claims
  start at that base. A full audit of earlier epochs still requires the
  original prefix and its settlement evidence.

These are local checks. A paid historical audit under roadmap 6.4.3 needs
an authorized range, authenticated starting state, historical rules and
independently verifiable evidence of the assigned work. Matching an
already published root or signing the CLI output cannot earn credit.

## Archive segments

History is cut into segments of `archiveSegmentBlocks`: segment `k` holds
heights `[k*S+1, (k+1)*S]`; the genesis document is retained permanently
instead. A segment is sealed once its last height is final; checkpoints seal
whole segments (`checkpointIntervalBlocks` is a multiple of `S`).

The segment stream is `u64(height) || u32(length) || canonical block bytes`
for every height in order, cut into `archivePieceBytes` pieces (the last may
be shorter). Pieces are the leaves of an ordered, count-committed v1 Merkle
tree (ADR 0008 construction, kind `archive`). The commitment records chain
id, segment index, first and last height, piece size, total bytes, piece
count, piece root and the last block hash, and
`segmentId = H("ARCHIVE/SEGMENT-ID", commitment)`. The builder computes
commitments from local blocks. The `archive-index` tree commits to the
ordered [encoded commitments](../../src/archive/ArchiveSegment.cpp).
The segment ID is 32 bytes. The stored commitment also carries the
geometry and roots needed to verify pieces.

### Proposed redundancy and repair

Roadmap 6.4.2 may add a versioned erasure code over the sealed stream.
Preserve the original segment ID, piece root and archive index. Bind the
coding parameters, original length, padding, fragment indices and fragment
commitments to that segment in separate authenticated metadata. Verify
that the encoding matches the original before relying on the redundancy.

For example, a Reed–Solomon trial with ten data fragments and six parity
fragments must recover identical original bytes from any ten distinct
valid indices. Reject duplicates, mixed segments and altered fragments.
With fewer than ten valid indices, obtain more fragments or another copy.
This example sets no network parameter. Six parity fragments add no
operators or complete replicas to the retention count.

Bind each repair assignment to a documented need such as a verified
deficit or a scheduled recovery drill. Stage the result in isolation.
Rebuild the canonical segment commitment and check its membership
against the authenticated archive index. Before restoring the range
to service, require an independent node to retrieve and replay it with
the original finality evidence. A fragment hash alone cannot establish
a repair. If any check fails, retain the original evidence and keep
deletion blocked.

## Proof of Archival

The following design uses reference calculations in [the archive
module](../../src/archive). The node's local self-audit can exercise a
proof. The chain currently lacks a finalized provider registry, bond
escrow, independent replica accounting and archival issuance.

Proof of Archival is a probabilistic **spot-check of a provider's ability to
return sampled pieces within a deadline**. It is not a formal proof of
retrievability or of exclusive physical storage: this construction has no
extractability proof and does not establish independent physical replicas.
The stronger formal meaning of retrievability requires an extraction
argument; see [Bowers, Juels and Oprea, *Proofs of Retrievability: Theory and
Implementation*](https://eprint.iacr.org/2008/175.pdf). Nodo does not claim
that theorem for this spot-check protocol.

Its narrower guarantee is:

- if a provider has a fixed subset containing a fraction `f` of a segment's
  pieces, a uniformly sampled `k`-piece challenge passes with probability at
  most `f^k`; this bound does not apply when it can obtain missing pieces
  during the response window;
- a provider can still fetch the data from someone else within the
  deadline (outsourcing). Short deadlines raise the cost; replica encoding
  (proof of replication) is future work;
- a provider cannot prove a negative, and nobody can prove that a provider
  did *not* answer: a missing answer may be censorship or an outage.

### Providers and assignment

Bonded archival custody is an optional responsibility. The basic
[protection role](../overview/proof-of-protection.md) admits participants
with zero NODO and any hardware capable of the assigned work. It requires
no archival bond, validator stake or full local archive.

An archive provider registers a signed intent with an Ed25519 key, an
**operator ID** identifying the party posting the bond, a bond amount
and a declared capacity. The bond limits the number of custody slots via
`slots <= bond / archiveMinBondPerSlotRawUnits`. Registrations become active
after `archiveProviderActivationDelayBlocks`. The assignment key uses
`H(providerId, hash of the block finalized at activation)`. This delays
knowledge of the assignment until after registration.

The network assigns `archiveReplicationTarget` slots per sealed segment by
rendezvous hashing over active providers, respecting capacity and bond, and
never giving two slots of one segment to the same provider **or operator**.
Rendezvous hashing keeps assignments stable as providers join or leave.

The current reference registry does not escrow the claimed bond or bind the
claimed operator ID to canonical economic state. Roadmap 6.9 requires
both checks during execution and independent replay. The reference
registry cannot authorize rewards or pruning.

### Challenges and proofs

Round `r` is issued at height `r*I+1` and seeded by the block finalized at
`r*I` (`I = archiveChallengeIntervalBlocks`); proofs are due by
`issue + archiveChallengeResponseBlocks <= next round`.

```text
seed    = H(chainId, r, seedBlockHash, providerId, segmentIndex, segmentId)
sample  = first k distinct H(seed, j, attempt) draws below the largest
          multiple of pieceCount under 2^64, reduced mod pieceCount
```

Anyone recomputes a challenge from finalized data; a challenge with chosen
samples is invalid. The seed-block proposer can still grind candidate blocks.
For a fixed held fraction `f`, at most `G` independent candidate seeds and
uniform samples, a union bound is `min(1, G * f^k)`; it is not negligible when
`f` is close to one or `G` is large. These assumptions also exclude rapid
outsourcing. The final challenge sample count and seed source need adversarial
analysis before activation; a beacon or delayed multi-block seed is a future
upgrade.

A proof carries the sampled pieces, their inclusion paths and the provider's
Ed25519 signature. [ArchivalProof](../../src/archive/ArchivalProof.cpp)
encodes the body as kind 306 and the complete proof as kind 307.
[ArchiveSignature](../../src/archive/ArchiveSignature.cpp) and
[SigningDomain](../../src/crypto/SigningDomain.cpp) derive the signed
digest as `H("SIGN/ARCHIVE", H("ARCHIVE/PROOF", encoded_body))`.
The proof ID uses `ARCHIVE/PROOF-ID` over the challenge and provider
IDs, segment, round, submitted height, sample count, indices and piece
digests. It excludes both the Merkle paths and the signature.
Verification costs `k` piece hashes, `k` Merkle paths and one
signature, and checks, in order: size cap, provider registered and active,
challenge binding, signature, finalized inclusion height and deadline window,
replay (each challenge is
answered once; a proof can never answer another round), sample set, then
each piece against the segment root.

### Outcomes, score and penalties

| Outcome | Meaning | Consequence |
| --- | --- | --- |
| `PASSED` | Valid proof within the window | Counts toward availability |
| `MISSED` | No valid proof by the deadline | Lowers availability. Earns no credit and supplies no evidence of fraud. |
| `FRAUD` | The provider **signed** an invalid answer to its own valid challenge | Verifiable `ArchivalFaultEvidence`; immediate removal; the only basis for a bond penalty (`archiveFraudPenaltyBasisPoints`) |

The archival availability score measures challenge responses as
`passed / issued` per slot and epoch with issued challenges. It cannot
establish that a newly published block was available to peers. Roadmap
6.4.5 tests that question separately through data availability sampling.
An epoch fails on fraud or an availability score below
`archiveMinAvailabilityBasisPoints`.
Reliability ramps from `archiveReliabilityFloorBasisPoints` to 1.0 over
`archiveReliabilityRampEpochs` consecutive good epochs and drops to the
floor after a failed one. `archiveRemovalFailedEpochs` consecutive failures
remove a provider. Bad signatures, wrong challenges, late and duplicate
messages change nothing: an unauthenticated or replayed message is not a fact
about a provider. **No penalty without verifiable evidence.**

### Replication

In the [reference report](../../src/archive/ArchivalScoreLedger.cpp),
`provenReplicas` counts distinct operator IDs for assigned providers
with challenges, sufficient response scores and no fraud for that
segment. Physical independence and recovery still require separate
evidence. The report distinguishes original history bytes, replica
bytes based on the count and target replica bytes.

Segments below the target are under-replicated. Segments at or below
`max(1, minProvenReplicasBeforePrune)` are critical. These counts can
inform demand for new custody assignments. The successor must verify
them from finalized evidence before relying on them for payment or
retention decisions.

### Rewards

Roadmap 6.9 must derive each custody result from a finalized assignment,
challenge, response and actual inclusion height. A valid spot-check proves
one timely response. Roadmap 6.4.1 must specify how to verify service
over time and separately demonstrate that an independent node can recover
the data. Require periodic recovery tests even during low transaction
volume. An epoch score cannot fill gaps between samples or establish an
hour of coverage.

Roadmap 6.11 applies the [cooperative protection rules](adr-0018-cooperative-protection.md)
once per accepted contribution. The interval budget and useful work
target apply under the [global funding cap](adr-0020-genesis-and-monetary-policy.md#annual-authorization).
There is no second archival
payment at the end of a custody epoch. Each participant must complete
successive individual cycles of 3,600 seconds of verified coverage in
finalized protocol time. Closing a partial cycle leaves earlier completed
cycles intact. Credit the basic share after that hour's evidence closes.
Settle the supplement when all overlapping cycles for the affected
interval are decided. Redistribute the partial
cycle's share in proportion to the eligible work in that same interval.
If nobody qualifies, the authorization expires unpaid. An incomplete cycle alone
does not justify a bond penalty or cancel a custody obligation.

The [archival reward calculator](../../src/economics/ArchivalRewardSchedule.cpp)
is a reference experiment. Its audit repeats the calculation on supplied
epoch tallies. It cannot authenticate their origin, establish coverage
or authorize payment. Preserve its parameters for historical identifiers
and tests. Use finalized evidence for the successor's native accounting.

### Sybil resistance

Require a bond for each custody slot and enforce one assignment per
operator per segment. Count only operators with qualifying proofs.
Distinct keys alone cannot establish independent operators or physical
replicas. The successor must test shared infrastructure, collusion and
attempts to submit the same work through several identities before
relying on operator diversity. Registration requires no real-world
identity. Any network diversity signal must preserve operator privacy.
Reward qualification gives no permission to prune a body.

### Serving data

The development profile pays nothing for reported transfers of snapshots,
ranges or recovery data. Any successor service task needs independently
verifiable delivery and a distinct work identity. Reusing a custody
response as a second claim for serving those bytes is prohibited.
Ordinary delivery and independent confirmation are covered by the
[service duties](adr-0023-hybrid-archival.md#who-earns-units). A pause
of a verification path cannot release an obligation or establish fraud.

## Wire messages

[HistorySyncMessages](../../src/node/history/HistorySyncMessages.cpp)
defines 15 message types. Each uses runtime kind 314 followed by a `u16`
variant tag. They cover checkpoint, snapshot manifest and chunk requests
and responses, history range requests (1–4 blocks), archive indexes,
replication status, provider and segment announcements, challenges and
proofs. Checkpoint IDs, digests and proof siblings are raw hashes. The segment
announcement uses an encoded account reference for the provider ID.
Hexadecimal checkpoint IDs appear in the CLI and filenames.

[HistorySyncLimits](../../include/node/history/HistorySyncMessages.hpp)
caps the message at 4 MiB, chunks at 256 KiB and index entries at 1,024.
Embedded objects still require their own decoding and validation.
The request guard tracks expected responses, timeouts, outstanding
requests, peers and bytes served. The [live block sync
path](../protocol/networking-and-sync.md#sync) uses separate messages.

## Storage layout and migration

The history layout originated in schema 2. Fresh initialization creates
the directory tree. Files appear as the corresponding operations run.

```text
history/checkpoints/<height>.checkpoint
history/checkpoints/conflicts/<height>-<id>.checkpoint
history/snapshots/<height>.snapshot
history/archive/commitments/<segment>.segment
history/archive/self_audit.nodo
history/pruning/manifest.nodo
history/pruning/journal.nodo
bootstrap/<checkpoint-id>/header.nodo
bootstrap/<checkpoint-id>/history/checkpoints/<height>.checkpoint
bootstrap/<checkpoint-id>/history/snapshots/<height>.snapshot
bootstrap/<checkpoint-id>/blocks/block_<successor-height>.nodo
bootstrap/<checkpoint-id>/store/
bootstrap/<checkpoint-id>/runtime/
```

The root manifest selects the active generation. The installed proof
stays outside rolling retention. A checkpoint installation starts new
scheduled checkpoints from that base and its archive frontier. See
[publication and recovery](../architecture/storage-and-reload.md#checkpoint-installation-and-recovery)
for interruption handling and pin replacement.

A directory schema match alone cannot upgrade a kind 313 snapshot. Keep
the original evidence intact. Reconstruct kind 324 from verified history
in a separate directory and issue fresh pins independently of the
snapshot source. The changed digest also changes the checkpoint ID and
all later links to it. A previous pin cannot authorize the replacement.

The pruning manifest has a separate version from the data directory.
Valid `NODO_PRUNING_MANIFEST_V2` files remain readable. The next new
policy publication writes `NODO_PRUNING_MANIFEST_V3`, retaining counters
and recording the tip hash, the previous publication digest when present,
the checkpoint interval and exact snapshot removals as inclusive runs
at that interval. V2 counts cannot identify individual missing snapshots.
Recovery accepts a compatible pending V1 pruning journal only after
validation. New publications use `NODO_PRUNING_JOURNAL_V2`. Both
manifest formats require zero deleted block bodies.

[StorageSchemaVersion](../../src/storage/StorageSchemaVersion.cpp)
sets both current and minimum data-directory schema to 5 for `nodo/0.18`. The wire profile must also match.
Normal startup rejects schemas 1 through 4. Preserve historical roots and
the corresponding execution and validation rules. Replacing the text of
schema 4 governance outcomes with typed fields would invalidate certified history.
[StorageMigration](../../src/node/history/StorageMigration.cpp)
checks the current schema, protocol and genesis in its unpinned mode.
With independent genesis and tip pins it can install authenticated
schema 4 history and its typed projection in separate generations.
The source remains intact. See
[offline storage migration](../architecture/storage-and-reload.md#offline-storage-migration)
for recovery and the activation boundary.

## Parameters

[HistoryParameters](../../src/config/HistoryParameters.cpp) defines the
network profiles below. `deterministicId()` commits the network-wide
parameters. Node-local retention settings and codec limits are separate.

| Parameter | localnet | localnet-soak | testnet-candidate |
| --- | --- | --- | --- |
| `checkpointIntervalBlocks` | 8 | 64 | 43200 |
| `checkpointConfirmationBlocks` | 2 | 8 | 600 |
| `weakSubjectivitySeconds` | 14 days | 14 days | 14 days |
| `minimumPruningRetentionBlocks` | 16 | 128 | 86400 |
| `minimumRetainedCheckpointSnapshots` | 2 | 2 | 3 |
| `snapshotChunkBytes` | 16 KiB | 64 KiB | 256 KiB |
| `archiveSegmentBlocks` | 4 | 16 | 43200 |
| `archivePieceBytes` | 512 | 4 KiB | 64 KiB |
| `archiveChallengeIntervalBlocks` | 4 | 16 | 4320 |
| `archiveChallengeResponseBlocks` | 2 | 8 | 720 |
| `archiveChallengeSamples` | 4 | 8 | 32 |
| `archiveReplicationTarget` | 3 | 3 | 5 |
| `archiveMinProvenReplicasBeforePrune` | 0 | 0 | 3 |
| `archiveRewardShareBasisPoints` | 1000 | 1000 | 1000 |
| `archiveMinAvailabilityBasisPoints` | 8000 | 8000 | 9000 |

The reference `archiveRewardShareBasisPoints` value is committed in
`historyParametersId`. It grants no budget in the successor profile.

Mainnet has no profile until Phase 10 locks it.

## Threats and mitigations

The table states design controls to verify. It includes production goals for
peer retrieval, archival bonds and bounded storage that remain open.

| Threat | Mitigation |
| --- | --- |
| False checkpoint | Id must equal the out-of-band anchor; identity, schedule, link and QC verification |
| Invalid QC | Canonical quorum, exact block and parent, signatures and weight against the committed set |
| Conflicting checkpoints | Never overwritten; both preserved as evidence of a safety fault |
| False or poisoned snapshot | Chunk digest, recomputed state root, strict domain decoding, window and projection checks |
| Long-range history / eclipse at bootstrap | Weak-subjectivity anchor no older than 14 days; peers can only withhold, never forge |
| Gigantic snapshot, memory exhaustion | Size caps before decoding, chunk-by-chunk verification, memory grows with verified bytes only |
| Decompression bomb | Nothing is compressed or decompressed |
| Disk exhaustion | Bounded checkpoint snapshots, bounded legacy snapshot cache, size-capped reads |
| Path traversal | Names from integers only; pruning allow-list; journal paths re-validated; symlinks refused |
| Crash during pruning | PREPARE/DELETE/COMMIT journal, roll-forward recovery, quarantine on tampering |
| Partial corruption | Strict canonical decoding everywhere; `nodo checkpoint verify`; self-audit detects segment drift |
| Integer overflow | Checked arithmetic, 128-bit weights with deterministic down-scaling |
| Fake provider / fake proof | Signed registration, bond, delayed activation; Merkle and signature checks |
| Challenge grinding | Seed from a finalized block after assignment; bound `G*f^k` |
| Replayed or old-epoch proof | One answer per challenge id; deadline window; round-bound challenge ids |
| Duplicated proof | Replay guard; duplicates change nothing |
| Malformed segment | Strict commitment codec; geometry must match parameters |
| Sybil providers | Bond per slot, operator diversity, proven-operator replication |
| Under-replication | Network assignment, distinct verified operators, critical-segment pruning floor |
| Withholding | Missed challenges lower the availability score and can lead to removal. Only proven fraud can justify a bond penalty. |

## Consequences and gates

The BFT consensus and its quorum certificates remain the only source of
finality. Proof of Archival protects history and never votes. Roadmap
3.17 gates body deletion on bounded recovery, settlement and availability
proofs. On-chain archival transactions (6.9) and cooperative rewards
(6.11) need a protocol upgrade because the V1 registry of ADR 0011 is closed.
Live P2P history messages (5.9), weak-subjectivity checkpoint
distribution and authenticated validator-set transitions (5.3, 5.6)
remain open.

Use an isolated native-only successor to qualify 6.9 custody and recovery
and 6.11 cooperative settlement without changing V1. Rehearse governed
activation in 7.1 on that test network.
Under [ADR 0017](adr-0017-programmable-l1.md), programmable V2 must qualify
the same native checks again with executable history, code availability,
storage changes, receipts and logs covered by the retention and recovery
policy. A successful call or token transfer proves no archival work.
Neither the reference calculators nor a contract may authorize a payout.
