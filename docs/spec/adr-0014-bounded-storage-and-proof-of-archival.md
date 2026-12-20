# ADR 0014: Bounded node storage, finalized state checkpoints and Proof of Archival

**Status.** Accepted design decision. The development node can create and
verify scheduled checkpoints, full protocol snapshots and archive segment
commitments. It can restart from a locally pinned checkpoint, apply a
shared query window to both history indexes and remove selected snapshots
(3.13). The [CLI and retention guide](../development/sync-pruning-snapshots.md)
describes these operations. The [roadmap](../roadmap.md) keeps physical
block-body deletion blocked pending safe recovery from bounded history
(3.17). Live peer retrieval and verified installation (5.3 and 5.9) and
on-chain archival registration, proofs and rewards (6.9) remain open.

## Problem

A blockchain whose every node keeps every block forever makes the storage a
participant needs grow without bound. Nodo separates two duties that are
often confused:

1. **verifying the current state safely**; and
2. **preserving the complete history**.

A participant must be able to do (1) with bounded storage. The network as a
whole must keep doing (2), and the participants who do it must be able to
prove it and be paid for it.

> Users do not need to carry the whole history, but the network rewards the
> participants who preserve it and keep proving that it is still available.
> Historical preservation is protection work. It never replaces consensus.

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
| Local bodies, records, receipts, evidence, historical validator sets and epoch reports used for replay or settlement | Preserve all | Preserve all while 3.17 blocks body deletion |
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
flag and, when present, a 32-byte hash.

```text
networkName, chainId, genesisConfigId, protocolVersion, historyParametersId,
height, epoch, blockHash, previousBlockHash, blockTimestamp,
stateRoot, accountsRoot, validatorSetRoot, nextValidatorSetRoot,
consensusContextDigest, snapshotDigest,
archiveSealedSegmentCount, archiveIndexRoot,
previousCheckpointHeight, previousCheckpointId
```

- `stateRoot` commits accounts and the [protocol domains](../../src/node/ProtocolDomainCodec.cpp)
  for supply, burns, staking, validators, validator weights, slashing and
  governance. `accountsRoot` alone does not prove the path to the block's
  state root. The [coin-lot preview](../economics/coin-lots.md) remains
  optional and live checkpoints omit that domain. Rebuilding validator
  scores still requires older settlement blocks.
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
and excludes the QC. Different valid vote subsets for the same body
therefore give the same ID.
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
uses runtime kind 313. It represents checkpoint state in two parts.

- `state`: the existing `FastSyncSnapshot` (accounts and every protocol
  domain payload) with `createdAt` equal to the block timestamp, so every
  honest node encodes identical bytes;
- `consensusWindow`: the frozen validator sets for heights
  `[max(1, H+1-kEvidenceMaxAgeBlocks), H+1]`, so equivocation evidence that
  is still admissible after `H` (ADR 0004) can be verified.

A snapshot is accepted against a checkpoint only if all of these hold:
identity matches; height, block hash and block timestamp match; **the state
root recomputed from the carried accounts and domain payloads equals the
checkpoint state root**; every domain decodes strictly; the window covers
exactly the evidence age, changes only at epoch boundaries, its set at `H`
matches the QC set root, its set at `H+1` equals the deterministic
`ValidatorSetSchedule` projection of the committed validators domain, and
its digest matches; the chunked digest matches; the size is within
`maxSnapshotBytes`.

Recomputing the state root is mandatory everywhere a snapshot enters the
node, including the legacy fast-sync manifest path. Before this ADR, that
path checked only the account root against the accounts the same peer sent,
so a peer could pair a genuine `(blockHash, stateRoot)` with fabricated
balances.

## Bootstrap from a checkpoint

The [bootstrap verifier](../../src/node/history/CheckpointBootstrap.cpp)
checks a supplied anchor, checkpoint, snapshot and contiguous suffix.
`nodo checkpoint verify-bootstrap` reads local files and can stop at a gap.
Its verified height covers only the supplied suffix. The separate
[local installation command](../development/sync-pruning-snapshots.md#installing-an-authenticated-base)
publishes the selected base and its proof in a fresh genesis directory.

```text
trusted anchor "<height>:<checkpointId>" (out of band, ADR 0004)
  -> served checkpoint has exactly that id
  -> anchor is no older than weakSubjectivitySeconds (<= 14 days)
  -> identity and parameters
  -> snapshot digest (before decoding) -> state root, domains, window
  -> QC verified against the committed set
  -> every later block: parent link, header hash, its own QC against the
     frozen set for its height, deterministic replay, header state root
  -> verified tip state
```

Without an anchor the bootstrap is refused: a peer can fabricate a
self-consistent history signed by keys whose stake has long unbonded
(long-range attack), and replay from genesis does not resolve that either.
Historical validator sets in the window are trusted through the anchor; the
current set is additionally proven by the QC. Authenticated set-transition
chains that remove the out-of-band step are a Phase 5 item.

The chunk server and assembler use fixed-size chunks with a possibly
shorter final chunk. Each Merkle proof is checked against `snapshotDigest`.
The reference codecs do not require decompression. Live peer retrieval
and verification before durable installation remain open.

## Retention and pruning

### Query window and publication

[RetainedHistory](../../src/node/history/RetainedHistory.cpp) pins the
finalized tip `T` and one retention publication. Let `F` be zero for a
genesis installation or `B + 1` for a pinned checkpoint. `ARCHIVE` starts
at `F`. In `NORMAL`, let `W` be the greater of the requested block count
and the network minimum. The first height is `F` when `T <= W`, otherwise
`max(F, T - W + 1)`. Both ends are inclusive. Genesis stays queryable
when present. The window is empty immediately after installing `B`.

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
| Block bodies | Preserve every local body until 3.17, then apply all floors including the configured block window and network minimum |
| Replay base | Bodies above the verified checkpoint base stay |
| Reward settlement | Every block of the epoch whose settlement is pending |
| Governance in progress | From the creation of the oldest open proposal |
| Treasury timelocks | From the oldest approved or queued action |
| Archive availability | Only segments proven by `archiveMinProvenReplicasBeforePrune` distinct operators |
| Validator-set history, slashing evidence | Evidence admission window (ADR 0004), carried by the snapshot window |
| Checkpoint snapshots | Protect the installed base, the verified pruning base and at least the larger of the configured count and `minimumRetainedCheckpointSnapshots` in `NORMAL` |
| Legacy fast-sync snapshots | Keep the newest cache entry and protect any legacy boundary needed by the loader when planning removals |

The pruning base is the newest checkpoint at least
`checkpointConfirmationBlocks` deep whose identity, snapshot and QC
re-verify locally. Selecting it leaves the installed replay base unchanged.
To release scheduled snapshots the engine requires a verified pruning
base and checks the scheduled snapshots against their checkpoints and
the corresponding local finalized blocks above the installed base.

**Physical body deletion remains blocked under 3.17.** Validator scores
still depend on prior settlement records and a partial epoch can lack
participation evidence. Enabling deletion requires complete authenticated
replay state, atomic replacement of the base and suffix, safe recovery
and settlement from bounded history, and verified independent archive
replicas. A prospective floor or a successful local self-audit cannot
satisfy these gates.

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

## Audit modes

- **Full historical audit.** `nodo chain audit` requires history and
  reports from genesis. Either storage mode can audit a complete local
  history across its RPC window boundary.
- **Checkpoint-forward audit.** `nodo checkpoint audit-suffix` verifies
  the locally installed base and subsequent finalized history. Its claims
  start at that base. A full audit of earlier epochs still requires the
  original prefix and its settlement evidence.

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

A provider registers a signed intent: Ed25519 key (its only identity, no
personal data), an **operator id** (the economic identity posting the bond),
a bond and a declared capacity. Bond bounds slots:
`slots <= bond / archiveMinBondPerSlotRawUnits`. Registrations become active
after `archiveProviderActivationDelayBlocks`; the assignment key is
`H(providerId, hash of the block finalized at activation)`, unknown at
registration time, so keys cannot be ground to land on a chosen segment.

The network assigns `archiveReplicationTarget` slots per sealed segment by
rendezvous hashing over active providers, respecting capacity and bond, and
never giving two slots of one segment to the same provider **or operator**.
Rendezvous hashing keeps assignments stable as providers join or leave.

The current reference registry does not escrow the claimed bond or bind the
claimed operator id to canonical economic state. These anti-Sybil rules only
become enforceable after the on-chain activation in roadmap 6.9; the reference
registry must not be used to authorize rewards or pruning today.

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
| `MISSED` | No valid proof by the deadline | Lowers availability and reward. **Never evidence.** |
| `FRAUD` | The provider **signed** an invalid answer to its own valid challenge | Verifiable `ArchivalFaultEvidence`; immediate removal; the only basis for a bond penalty (`archiveFraudPenaltyBasisPoints`) |

Availability is `passed / issued` per slot and epoch. An epoch with
availability under `archiveMinAvailabilityBasisPoints`, or with fraud, fails.
Reliability ramps from `archiveReliabilityFloorBasisPoints` to 1.0 over
`archiveReliabilityRampEpochs` consecutive good epochs and drops to the
floor after a failed one. `archiveRemovalFailedEpochs` consecutive failures
remove a provider. Bad signatures, wrong challenges, late and duplicate
messages change nothing: an unauthenticated or replayed message is not a fact
about a provider. **No penalty without verifiable evidence.**

### Replication

Replication counts **distinct operators that proved the segment** in the
epoch, never claimed or assigned identities. Segments below the target are
under-replicated; segments at or below `max(1, minProvenReplicasBeforePrune)`
are critical. Bytes are accounted as history bytes, proven replica bytes
and target replica bytes; prices are left to governance and never
hard-coded.

### Rewards

Archival rewards are part of the Epoch Protection Budget, bounded by
`EpochEmissionPolicy`:

```text
Epoch Protection Budget (= epoch emission cap)
  Consensus      remainder, at least 60%
  Availability   0 until a verifiable metric exists
  Data protection 0 until challenge settlement exists
  Archival       archiveRewardShareBasisPoints (protocol cap 30%)
```

```text
weight(slot) = bytes(segment) x scarcity(proven replicas)
               x availability(passed/issued) x reliability
target       = sum(bytes) x replicationTarget          (all multipliers 1.0)
reward       = archivalBudget x weight / max(target, sum(weights))
```

Below the target, every weighted byte earns the same rate, so a provider's
reward does not shrink when others join; scarce segments pay more per byte
(scarcity tiers: 1.0x at the target, rising as proven replicas fall, at most
5.0x). Above the target the budget is shared pro rata. A slot with no passed
challenge, availability under the floor or fraud earns nothing. The sum of
rewards never exceeds the budget and the remainder is **not minted**.
Arithmetic is integer-only and deterministic; `ArchivalRewardSchedule::audit`
recomputes a settlement for the supply audit. **No reward without measurable
protection work.**

### Sybil resistance

Ten thousand identities do not earn ten thousand rewards:

- slots need bond, so extra identities need extra capital and earn nothing
  per unit of capital;
- assignment is by the network, not the provider, and an operator never
  holds two replicas of one segment;
- replication and scarcity count proven distinct operators;
- an attacker with a fraction `α` of bonded capacity fills all `R` slots of
  a segment with probability about `α^R`, and even then the segment still
  has its one real copy.

Economically independent operators that collude, and one machine answering
for several independent operators, are not detectable by this protocol;
replica encoding is the long-term answer. Operators are never asked for
real-world identity; an optional coarse network-diversity signal must stay
privacy preserving.

### Serving data

Serving snapshots, ranges and recovery help is valuable but not provable
yet: a served byte cannot be distinguished from a fabricated claim without
the receiver's cooperation. It earns nothing in this version
(`SERVE_HISTORICAL_BLOCK` maps to the unbudgeted availability pillar).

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
```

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
sets both current and minimum data-directory schema to 5 for `nodo/0.16`.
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
| Under-replication | Network assignment, scarcity multipliers, critical-segment pruning floor |
| Withholding | Missed challenges lower score and reward and eventually remove; never slashed without evidence |

## Consequences and gates

The BFT consensus and its quorum certificates remain the only source of
finality. Proof of Archival protects history and never votes. Roadmap
3.17 gates body deletion on bounded recovery, settlement and availability
proofs. On-chain archival transactions, reward minting and supply accounting
need a protocol upgrade because the V1 registry of ADR 0011 is closed
(6.9). Live P2P history messages (5.9), weak-subjectivity checkpoint
distribution and authenticated validator-set transitions (5.3, 5.6)
remain open.

Use an isolated native-only successor to qualify the 6.9 rules without
changing V1. Rehearse governed activation in 7.1 on that test network.
Under [ADR 0017](adr-0017-programmable-l1.md), programmable V2 must qualify
the same native checks again with executable history, code availability,
storage changes, receipts and logs covered by the retention and recovery
policy. A successful call or token transfer proves no archival work.
Neither the reference calculators nor a contract may authorize a payout.
