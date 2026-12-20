# Sync, Pruning and Snapshots

The running node catches up by importing finalized **blocks**. A local
installation can restart from genesis or from an independently pinned
checkpoint plus the finalized blocks above it. [ADR 0014](../spec/adr-0014-bounded-storage-and-proof-of-archival.md)
describes the intended bounded-storage design. The checkpoint verifier
and pruning planner implement parts of that design. See [Storage and
reload](../architecture/storage-and-reload.md) for directory schema 5
and [Inspect storage](../getting-started/verified-commands.md#inspect-storage)
for executable examples.

The `nodo/0.15` runtime commits typed governance outcomes and metered
block work. The node rejects `nodo/0.14` histories even though both profiles
use schema 5. Preserve `nodo/0.13` data separately for historical validation.
A schema 4 snapshot
cannot authorize schema 5 execution or replace replay under the historical rules.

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
after a finalized block or batch is stored. At a scheduled height it
attempts to create a linked checkpoint, snapshot and archive commitments.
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
| `nodo checkpoint verify` | Checks all stored checkpoints or the one selected by `--height H`. Requires the corresponding snapshots and validates identity, state, QC, predecessor link and archive index. Verification fails if a requested snapshot was pruned. |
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
governance, slashing, staking, supply, validators and validator weights.
This excludes the optional coin-lot preview. Verification decodes the
domains, recomputes the state root and checks the validator window and
next-set projection against the checkpoint.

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
The target must still be at genesis and have no pending finalization journal.
The source must contain the checkpoint, its full snapshot and the original
finalized block file at the selected height. The command extracts the header,
recomputes its ID and verifies the pinned checkpoint, certificate and state.
It saves the header and proof outside the rolling archive and publishes the
manifest last. Only the selected checkpoint is installed. Catch up with
finalized blocks beginning at the next height.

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
Genesis-based directories need no conversion.

A validator needs the complete participation history for any epoch it
settles and enough earlier score records to establish each previous score.
If a checkpoint omits that evidence, settlement stops. Retain the source
history for recovery. Automatic body pruning remains blocked under 3.17.

`SnapshotChunkServer`, `SnapshotAssembler` and the history message codecs
support local chunk and proof processing. Live peer retrieval remains open
under 5.3 and 5.9. A manifest can establish internal consistency only.
`importSnapshot` rejects activation and leaves the runtime, history and
sync cursor unchanged.

## Retention and pruning

Storage modes select retention rules. They do not change validator or
observer roles or start a header-only client.

| Mode | Current behavior |
| --- | --- |
| `ARCHIVE` (default) | Keeps all finalized blocks and scheduled checkpoint snapshots. |
| `NORMAL` | Keeps all finalized blocks, the newest configured checkpoint snapshots and the verified base snapshot. The network minimums apply. |
| `LIGHT` | Uses the minimum block window for planning and the same snapshot rules as normal. Still needs every finalized block. |

[HistoryRetentionPolicy](../../src/node/history/HistoryRetentionPolicy.cpp)
considers confirmation, reward settlement, governance, treasury and replica
requirements. Block-body deletion stays **blocked** because reload still
starts at genesis. The separate [fast-sync cache](../../src/node/FastSyncSnapshotStore.cpp)
normally retains only the latest `.fastsnap`, even in archive mode.
Automatic writes occur at the end of each validator epoch. The snapshot
uses the block timestamp so a delayed write produces the same digest.
Between boundaries the runtime manifest advances while the cache keeps
the previous snapshot. A new directory may have no cached snapshot yet.

`nodo pruning status` reports a plan. `nodo pruning run --mode normal --dry-run`
previews it without applying changes. A real run records the selected policy,
even if no snapshot is eligible. `--retain-blocks N` and
`--retain-snapshots N` adjust the plan. The configured non-archive policy
can run again when a checkpoint reaches confirmation depth.
`nodo archive enable` records archive mode for future retention. It cannot
restore files already pruned.

[HistoryPruningEngine](../../src/node/history/HistoryPruningEngine.cpp)
journals planned snapshot removals under `history/pruning/`, deletes
allowed files, writes the pruning manifest and removes the journal.
Reload can finish an interrupted run. It rejects a malformed journal,
attempts to quarantine it and fails that startup. A legacy
`runtime/pruning_manifest.nodo` uses a separate format and suppresses
automatic application of the history policy.

## Archive segments and Proof of Archival

`nodo archive status` distinguishes sealed segments from stored commitments.
`nodo archive segments` lists commitments. Both support `--json`.
`nodo archive self-audit` checks a local segment against its commitment,
constructs a challenge from a locally stored seed block and verifies the
proof with a local test identity. It defaults to the latest committed
segment or accepts `--segment INDEX`. A suitable challenge round and seed
block must exist. Local success does not demonstrate independent replicas.
Network challenges, on-chain proofs and archival rewards remain open
(roadmap 6.9).
