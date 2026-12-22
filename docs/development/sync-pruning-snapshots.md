# Sync, Pruning and Snapshots

The running node catches up by importing finalized **blocks**. A local
installation can restart from genesis or from an independently pinned
checkpoint plus the finalized blocks above it. [ADR 0014](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
describes the storage contract. `NORMAL` bounds historical RPC queries
and can release old snapshots. Both modes still keep all local block
bodies. See [Storage and reload](../architecture/storage-and-reload.md) for directory schema 5
and [Inspect storage](../getting-started/verified-commands.md#inspect-storage)
for executable examples.

The `nodo/0.18` runtime commits the [monetary ledger](../economics/coin-lots.md),
locked stake, typed governance outcomes and metered block work.
It rejects histories from `nodo/0.14` through `nodo/0.17` even though
all five profiles use schema 5.
Preserve `nodo/0.13` data separately for historical validation.
A schema 4 snapshot cannot authorize schema 5 execution or replace
replay under the historical rules.

## Live block sync

[NodeOrchestrator](../../src/node/NodeOrchestrator.cpp) handles chain
status, persistent block requests and responses. A status or announcement
can trigger catch-up. A block announcement alone cannot append a block.
The responder reads the finalized artifact and sends the encoded block,
state root and finality record. The current
[batch limit](../../include/core/ProtocolLimits.hpp) is one block.

[PersistentBlockStateSyncApplier::importFinalizedBatch](../../src/node/PersistentBlockStateSync.cpp)
checks overlap with the local chain and verifies the new block's identity,
parent, state root and finality record against the historical validator set.
It runs the certified block through the runtime pipeline on a staged copy,
compares the resulting finality record, audits slashing effects and commits
the batch under the [manifest transaction](../architecture/storage-and-reload.md#finalized-block-persistence).
After publication the live runtime adopts the new tip. Cleanup of pending
evidence and updates to `sync/checkpoint.conf` can be retried independently.
The cursor tracks progress locally. It grants no authority to start from a
peer's state.

## Finalized state checkpoints

[CheckpointService](../../src/node/history/CheckpointService.cpp) runs
after a finalized block or batch is stored. It recreates the intermediate
scheduled states from the authenticated parent and the confirmed blocks.
Each scheduled height gets a linked checkpoint, snapshot and archive
commitments when the required history is present. A batch crossing the
confirmation threshold triggers maintenance even if the tip itself is
between thresholds.
The checkpoint carries the block's PRECOMMIT QC. That QC authenticates
the block hash, whose header commits the state root. It does not separately
sign every checkpoint field. Missing earlier checkpoints can prevent new
ones from being created. A checkpoint failure does not undo finalization.

[HistoryParameters](../../src/config/HistoryParameters.cpp) defines the
following limits in blocks except for the snapshot count.

| Profile | Checkpoint interval | Confirmation depth for pruning | Minimum block window | Minimum snapshots | Blocks per archive segment |
| --- | ---: | ---: | ---: | ---: | ---: |
| `localnet` | 8 | 2 | 16 | 2 | 4 |
| `localnet-soak` | 64 | 8 | 128 | 2 | 16 |
| `testnet-candidate` | 43,200 | 600 | 86,400 | 3 | 43,200 |

For the following [history commands](../../src/app/CommandLineInterfaceHistory.cpp)
supply `--data-dir PATH` for the initialized node. Run offline changes
with the daemon stopped.

| Command | Result |
| --- | --- |
| `nodo checkpoint status` | Shows interval, counts, latest checkpoint, age and next height. With `--json` returns the storage report. |
| `nodo checkpoint list` | Lists local checkpoint IDs and snapshot availability. With `--json` returns the checkpoint list. |
| `nodo checkpoint show` | Prints the newest checkpoint as JSON. Use `--height H` to select another. |
| `nodo checkpoint verify` | Checks all stored checkpoints or the one selected by `--height H`. Verifies snapshot contents, checkpoint identity, QC, predecessor link and archive index. For a recorded snapshot removal it verifies the checkpoint and QC by replay without writing a snapshot. An unexplained gap fails verification. |
| `nodo checkpoint backfill` | Replays stored blocks from the active base and writes scheduled artifacts. Building the next archive index requires authenticated segment commitments for the earlier range. |
| `nodo checkpoint install` | Verifies a local source against an independent pin and publishes the selected base into an initialized genesis directory. |
| `nodo checkpoint audit-suffix` | Replays the retained range and audits its finality, state, receipts, supply and reward evidence. |

At genesis the checkpoint list is empty. Both `show` and `verify` fail
when no checkpoint exists. A local checkpoint check does not establish
independent trust in a remote validator set.

## Full protocol state snapshots

[FullProtocolStateSnapshot](../../src/node/history/FullProtocolStateSnapshot.cpp)
wraps a `FastSyncSnapshot` and a validator-set window for evidence and
consensus. The runtime commits accounts plus the domains in
[ProtocolDomainCodec](../../src/node/ProtocolDomainCodec.cpp) for burns,
coin lots, governance, slashing, staking, supply, validators and validator
weights. Verification decodes all eight domains, recomputes the state root
and checks the validator window and next-set projection against the
checkpoint.

The `coin_lots` domain carries the genesis allocations and ordered monetary
events through the checkpoint height. Replaying them restores spent IDs
even when the block bodies that consumed them are absent. The verifier
checks the funding against the pinned genesis and reconciles account
ownership, stake, deposits, burns and treasury payments. A missing ledger
or a balance transfer between owners without matching lot history fails
verification even when the total supply is unchanged.

The [snapshot codec](../architecture/incremental-state-commitment.md#portable-snapshots)
uses canonical fragments for large domains. It rejects altered, missing,
misordered or unevenly partitioned fragments and independently replays
signed monetary events. An oversized aggregate cannot be installed or
used to justify pruning. Network retrieval still requires item 5.3.

### Local snapshot pages

Back up the complete `history/snapshots/` directory together with its
checkpoints while the node is stopped. A single `<height>.snapshot` can
reference pages shared by several heights. Each installed checkpoint
generation has its own directory. Preserve the pages there as well.

[HistoryStore](../../src/node/history/SnapshotPages.cpp) reads both the
original portable files and local `NDOPAGE1` manifests. A publication
writes a recovery marker, stores changed pages by content hash and
atomically publishes the manifest last. The manifest binds the height,
portable length and ordered page descriptors. Fragments below 256 bytes
are inline. Each external page contains at most 64 KiB.

`HistoryStore::streamSnapshot` checks the portable length before emitting
bytes and verifies each referenced page. Discard partial output on error.
`snapshotDigest` groups these same bytes into the network's canonical
chunks for the V1 Merkle root. Local page boundaries do not affect the
checkpoint ID. The [page tests](../../tests/node/history/SnapshotPagesTests.cpp)
compare both layouts, digests, size limits and recovery after interrupted
writes and removals. The trusted checkpoint and QC checks below still apply.

## Bootstrap from a checkpoint

`nodo checkpoint verify-bootstrap` reads **local files** from
`--source-dir PATH`. Select the verifying node's own genesis with
`--network` and `--data-dir`. Supply an independently trusted
`--trusted-checkpoint HEIGHT:CHECKPOINT_ID`, with a 64-character hex ID.
[CheckpointBootstrapVerifier](../../src/node/history/CheckpointBootstrap.cpp)
checks the anchor, network, snapshot digest, state, validator window and
QC. It compares the checkpoint block time with the command's timestamp
(defaulting to the current clock). The age limit is 14 days and the
allowed future skew is 300 seconds.

The CLI reads consecutive later block files until it encounters a missing
or non-regular file. The verifier checks each supplied extension, QC and
replayed root. Check the **verified tip height** in the output. A success
proves the supplied contiguous suffix only. The command neither installs
the verified state nor establishes that the source supplied its latest tip.

### Installing an authenticated base

Stop the daemon and initialize a separate target directory on the same
network. Obtain the height and checkpoint ID independently of the source.
Use `nodo checkpoint install --data-dir TARGET --source-dir SOURCE --trusted-checkpoint HEIGHT:CHECKPOINT_ID`.
The target must still be at genesis with no unresolved alarm or pending
finalization or pruning journal.
The source must contain the checkpoint, its full snapshot and the original
finalized block file at the selected height. The command extracts the header,
recomputes its ID and verifies the pinned checkpoint, certificate and state.
It saves the header and proof outside the rolling archive and publishes the
manifest last. By default the command installs only the selected checkpoint.
To include up to four contiguous successors in the same publication, add
`--height TIP`, where TIP is the desired final height. For an anchor at
height 8, a tip of 12 includes blocks 9 through 12. An absent body,
mismatched certificate or execution failure rejects the entire request.
Catch up from the next height after the published tip.

On restart, the loader verifies the original proof with its recorded local
acceptance time and requires the same header, certificate and state. A
missing or changed proof prevents startup even if the cached tip is intact.
The block at the checkpoint height has no local body. Use
`nodo checkpoint audit-suffix --data-dir TARGET` for the retained history.
The genesis-wide `nodo chain audit` requires the earlier blocks and reports.

Preserve any older installation that stored a placeholder block or lacks
`header.nodo` or `checkpointProofHash`. Reinstall into a fresh target from
the original local source with an independently trusted, current pin. The
earlier representation lacks the evidence needed for automatic conversion.
Older kind 313 snapshots also require a new checkpoint ID. Preserve the
old source and regenerate kind 324 checkpoints in a separate directory
by replaying authenticated, complete history. Obtain the replacement pin
independently. The older snapshot cannot supply missing votes or scores.

Checkpoint recovery now carries validator scores, participation and
pending settlement data. Keep an archive for complete historical audits.
Installing a checkpoint never removes the original source history.

`SnapshotChunkServer`, `SnapshotAssembler` and the history message codecs
support local chunk and proof processing. Live peer retrieval remains open
under 5.3 and 5.9. A manifest can establish internal consistency only.
`importSnapshot` rejects activation and leaves the runtime, history and
sync cursor unchanged.

## Retention and pruning

Storage mode determines which local history a client can query and which
snapshots the node can retire. Both modes support validators and observers.

| Data | `ARCHIVE` (default) | `NORMAL` |
| --- | --- | --- |
| Blocks by height or hash, transactions and transaction proofs over RPC | Every local body | Latest configured number of blocks, subject to the network minimum, plus genesis when present |
| Headers, QCs, checkpoint records, archive commitments and installed replay proof | Keep all | Keep all |
| Bodies, receipts, evidence, epoch reports and physical lookup indexes | Keep all local history | Retain all locally installed bodies and indexes for recovery, audit and validation in V1 |
| Scheduled checkpoint snapshots | Keep all available snapshots | Keep the newest configured count, the verified pruning base and the installed checkpoint |

`FULL` is an alias for `NORMAL`. `LIGHT` selects the minimum block
window and uses the same snapshot policy as `NORMAL`. Signing roles are
unchanged. The separate [fast-sync cache](../../src/node/FastSyncSnapshotStore.cpp)
keeps the latest write and the highest `.fastsnap` even in archive mode. A V1 reload boundary also protects the file at that height. Automatic
writes occur at validator epoch boundaries using the block timestamp.
Between boundaries the cache can lag the finalized tip.

### Change or inspect the policy

These examples use an initialized localnet directory named `validator`.
Stop the daemon for offline changes. Review the planned file removals and
preserve a backup before applying the policy.

```sh
nodo storage status --data-dir validator --json
nodo pruning status --data-dir validator
nodo pruning run --data-dir validator --mode normal --retain-blocks 16 --retain-snapshots 2 --dry-run
```

`pruning status` and `--dry-run` only calculate a plan. A real run can
delete snapshot files. The network raises either count to its minimum
when needed. To keep the current mode and change one count, omit
`--mode`. Supplying a mode explicitly selects the network defaults for
any omitted counts.

```sh
nodo pruning run --data-dir validator --mode normal --retain-blocks 16 --retain-snapshots 2
nodo node reload --network localnet --data-dir validator
nodo storage status --data-dir validator --json
nodo checkpoint list --data-dir validator --json
```

`NOOP` can mean that the policy was recorded with no files eligible
for removal. Check `mode` and the `pruning` fields in `storage status`.

| Field | Interpretation |
| --- | --- |
| `retentionBlocks` | Effective RPC window length. Zero means all local bodies. |
| `firstRetainedHeight` | Inclusive lower bound of the RPC body window. The upper bound is `finalizedHeight`. |
| `prunedHeight`, `bodyDeletionBlocked` | Physical body deletion stays blocked with `prunedHeight` equal to zero. |
| `journalPending` | A pruning journal remains on disk. Reload to recover before relying on the inventory. |

The top-level `maintenancePending` flag indicates an outstanding daemon
handoff. `checkpoints.firstDeferredHeight` identifies the first scheduled
checkpoint awaiting recovery, or zero when the queue is clear. The node
logs the height and cause when it writes `history/checkpoint.deferred`.
Keep this file and the retained snapshots together. After restoring export
capacity, use `nodo node reload` with the daemon stopped or let normal
finalization resume. Each pass recovers up to two heights in order. A
missing predecessor moves the cursor back before new checkpoints can
be published. Each completed height must pass independent verification
before the cursor advances. The node blocks pruning until recovery
finishes. An explicit `nodo checkpoint backfill` replays the full retained
history. An audit alone does not clear the deferred cursor.

At localnet height 40, a 16-block window includes heights 25 through 40.
With a genesis installation, height 0 also remains queryable. A query for
block 24 by height or hash returns `PRUNED`, and height 41 returns
`NOT_FOUND`. At height 41 the window advances to 26 through 41. For an
installation pinned at 32 the first local body is 33, and the checkpoint
body at 32 is `UNAVAILABLE`. An unknown hash or transaction ID proves
only a local miss. See [historical availability](json-rpc-public-api.md#historical-availability)
for transaction proof and header queries.

The [retained history view](../../src/node/history/RetainedHistory.cpp)
applies one window to both indexes at a finalized tip. A request already
in progress keeps the previous view. A mode change at an unchanged tip
publishes the new range through a single pruning manifest. To expose all
local bodies again and retain future checkpoint snapshots, run the following.

```sh
nodo archive enable --data-dir validator
nodo storage status --data-dir validator --json
```

Switching to archive mode cannot recover removed snapshots or the prefix
omitted during checkpoint installation. `nodo checkpoint backfill` can
regenerate scheduled artifacts where the required history and earlier
commitments remain available.

### What can be deleted

The [planner](../../src/node/history/HistoryRetentionPolicy.cpp) protects
both the installed checkpoint and the newest locally verified checkpoint
at the required confirmation depth. It checks the scheduled snapshots
against their proofs before retiring older snapshots. Legacy cache
rotation also protects the latest cache and any required reload boundary.

Read the three body fields of `pruning status` or `--dry-run` together.

- **Candidate boundary** is exclusive. It accounts for the block window,
  confirmed checkpoint, unsettled epoch, open proposals and pending
  treasury actions. A value of 9 leaves at most heights 1 through 8
  for further checks. Genesis always stays.
- **Block bodies safe below height** is zero in V1. There is no finalized
  record of bonded operator assignments, independent proofs and provider
  recovery to authorize deletion.
- **Block body pruning** stays `BLOCKED` even when a snapshot or cache
  removal can proceed. A zero archive minimum on localnet does not
  disable this protection.

The validator epoch has 43,200 blocks on every profile. The last block
of that interval still depends on all participation records for the
pending settlement. The first finalized block of the next epoch advances
the settlement floor. At tip 40 a 16-block RPC window hides body 24, but
the settlement floor still protects it on disk.

### Rehearsing archival checks

Run the following against a configured test build to exercise an isolated
copy of a finalized localnet history.

```sh
ctest --test-dir build -R '^node_history_PruningTests$' --output-on-failure
```

The [rehearsal](../../src/node/history/PruningRehearsal.cpp) verifies the
pin at height 16, recovers through height 24 and checks the retained
snapshots. The normal epoch protects all 24 blocks. An eight-block
interval available only in the experiment exposes heights 1 through 8
for verification. Two segments need three distinct operator IDs each.
The test checks six signed answers against the committed segments and a
post-checkpoint challenge. A missing or invalid answer, repeated operator,
stale pin or pending recovery leaves the covered range empty. The reader
checks the runtime and retention manifests, the pin and the retained
snapshots again after collecting the answers. Even a completed policy
change at the same height invalidates that measurement. Repeat the
experiment on the new publication. A node with a partial history cannot
infer missing activation hashes or earlier segment assignments from its
checkpoint alone.

The experiment has no writer or journal and cannot supply authorization
to the live engine. Response heights and operator identities still lack
on-chain verification and recovery checks (6.9 and 9B.4). Neither a
successful rehearsal nor `archive self-audit` enables body deletion.

### Interruption and migration

[HistoryPruningEngine](../../src/node/history/HistoryPruningEngine.cpp)
and finalization share the history writer lock. A run durably records
`history/pruning/journal.nodo` before removing eligible `.snapshot`
or `.fastsnap` files. Before releasing old caches it checks the surviving
cache against the finalized tip, an installed checkpoint or the local
block at that height. After durable removal of eligible snapshot names,
it collects only pages unreferenced by every surviving manifest. Recovery
repeats this check and syncs the page directory even when the last unlink
already succeeded.
It atomically publishes `history/pruning/manifest.nodo` and then retires
the journal. Recovery rejects block and index paths.

The [interruption test](../../tests/node/history/PruningTests.cpp) stops
the process after publication of the journal and manifest, after each
of two checkpoint and three cache file removals, after every released
page and after journal removal. Windows also tests interruption between
each retirement rename and deletion. A second interruption exercises
recovery of the journal and page directory. Every case must recover the
same two byte-identical snapshots, page set, latest cache and local bodies
as an uninterrupted run.
The [generation test](../../tests/node/history/AuthenticatedHeightTests.cpp)
also checks that replaying the journal leaves a same-named inactive
genesis cache untouched.

After interruption, keep both journals and run `nodo node reload` with
the original network and directory. Recovery resolves finalization first,
rechecks an unpublished deletion plan against the surviving proofs, and
finishes eligible removals. If the policy was already published, recovery
retires the journal without deleting restored files. An I/O failure can
be retried. A malformed or conflicting journal triggers quarantine and
fails that startup. Preserve the directory and investigate before retrying.

Valid **V2 pruning manifests** remain readable. The next new publication
writes **V3** automatically. To publish the existing settings explicitly,
preview `nodo pruning run --data-dir validator --dry-run` and then run
the same command without `--dry-run`. This can remove eligible snapshots.
The directory stays at schema 5. `storage migrate` does not convert the
pruning policy.

V3 records exact checkpoint snapshot removals. V2 stored only a count,
so older gaps remain of unknown origin. `checkpoint list --json` reports
`AVAILABLE`, `PRUNED` or `UNAVAILABLE` in `snapshotStatus`. A restored
snapshot takes precedence over a prior removal record. Use
`checkpoint verify --height H` to verify its contents. For a recorded
removal the command reports `VERIFIED_BY_REPLAY (snapshot PRUNED)` only
after replaying available history, checking the reconstructed commitment
and verifying the stored QC. This does not provide a bootstrap snapshot.
A separate legacy `runtime/pruning_manifest.nodo` can still require its
original fast-sync boundary on reload. It never enables automatic deletion.
Only a published history policy can enable automatic snapshot pruning.

## Archive segments and Proof of Archival

`nodo archive status` distinguishes sealed segments from stored commitments.
`nodo archive segments` lists local commitments by their original segment
index. Both support `--json`. For example, a localnet installation at
height 8 already commits two segments in its authenticated frontier.
After extending to height 16 the locally published segments are 2 and 3.
Missing data inside the local range makes the inventory unavailable.
`nodo archive self-audit` checks a local segment against its commitment,
constructs a challenge from a locally stored seed block and verifies the
proof with a local test identity. It defaults to the latest committed
segment or accepts `--segment INDEX`. A suitable challenge round and seed
block must exist. The test identity registers at the first block after
the base. Its activation requires the actual block at the activation
height. Local success does not demonstrate independent replicas.
Neither the storage mode nor a self-audit starts a paid protection cycle.
The development RPC reports `networkProofOfArchivalActive=false`.
Its `rewardShareBasisPoints` field is a reference parameter and grants
no payment.

The planned [cooperative protection role](../overview/proof-of-protection.md)
allows a participant with zero NODO to start without an archive or a
bond. Accepting responsibility for an assigned archival replica is a
separate bonded commitment under [ADR 0014](../spec/adr-0014-bounded-storage-and-proof-of-archival.md).
Roadmap 6.9 must verify custody on chain before 6.11 can count its work
toward an [hourly cycle](../spec/adr-0018-cooperative-protection.md).
Ending a cycle early forfeits its provisional share without releasing
custody. Reward eligibility never enables block body deletion.

### Reading the proposed service evidence

[ADR 0019](../spec/adr-0019-protection-work.md) distinguishes the evidence
needed for each service. The following checks are successor requirements.
The current CLI does not offer paid work or automatic fragment repair.

| Observation | What an operator still needs to check |
| --- | --- |
| A provider returns a valid sampled piece | Verify separate coverage records for the assigned period and test retrieval of the full committed range. |
| Peers can sample newly published data | Check the sampling assumptions and publication window. Test long-term retrieval separately. |
| A worker reconstructs missing fragments | Keep the result isolated until the original commitment matches and an independent node retrieves and replays the range with finality evidence. |
| A local audit succeeds | Inspect the starting anchor and exact height range. A local result cannot serve as a paid proof of execution. |
