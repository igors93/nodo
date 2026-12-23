# Storage and Reload

Each node uses its own data directory, selected by `--data-dir` (default
`.nodo`). Save the complete directory with the node stopped before an
upgrade. Retain the original until compatibility and replay are verified.
See the [verified commands](../getting-started/verified-commands.md) for
a fresh localnet and a repeat load.

## Storage schema

The version identifiers answer different questions.

| Identifier | Current meaning | Authoritative source |
| --- | --- | --- |
| Software release | CMake reads the repository version at configuration | [VERSION](../../VERSION), [CMakeLists.txt](../../CMakeLists.txt) |
| Wire protocol | `nodo/0.18` for the runnable network profiles | [config::kProtocolVersion](../../include/config/ProtocolVersion.hpp) |
| Network profile storage label | `NODO_STORAGE_V3` is checked by startup when validating network parameters | [NetworkParameters.hpp](../../include/config/NetworkParameters.hpp), [RuntimeStartupService.cpp](../../src/node/RuntimeStartupService.cpp) |
| Data directory schema | Both the current version and minimum supported version are **5** | [StorageSchemaVersion.cpp](../../src/storage/StorageSchemaVersion.cpp) |
| Binary object profile | Runtime version `0`. Protocol V1 uses a separate version `1` | [Canonical serialization](../serialization/canonical-serialization.md) |

The file `storage_schema.nodo` written by a fresh initialization contains

```text
NODO_STORAGE_SCHEMA_VERSION_V1
schemaId=NODO_NODE_DATA_DIRECTORY
version=5
minimumCompatibleVersion=5
```

The first line identifies the key-value file format. Normal startup
supports only directory `version=5`. The reader also requires
`minimumCompatibleVersion=5`, the expected schema
ID and an exact canonical round trip. Missing, malformed, unsupported and
future schema files prevent manifest loading.

The profiles from `nodo/0.14` through `nodo/0.18` use schema 5.
Their genesis or execution rules differ. Startup checks the wire protocol
in the manifest separately. Preserve older histories with the matching
binary and initialize a fresh directory for the current profile.
The current profile requires the [monetary ledger](../economics/coin-lots.md)
in both the authenticated tip and the full snapshot. Even a `nodo/0.16`
directory with exact locked genesis stakes lacks the liquid funding and
consumption history required since `nodo/0.17`. The [offline projection](../development/commitment-migration.md)
preserves a pinned 0.17 image and verifies the 0.18 commitments separately.

**There is no in-place directory upgrade.** Versions 1 and 2 predate the
runtime binary profile. Version 3 used the previous proposal signature and
evidence format. Version 4 committed governance descriptions in state roots.
Version 5 commits typed outcomes. Historical validation must reproduce the
original rules and bytes. Rewriting a version 4 marker changes neither the
genesis binding nor the roots certified by the old signatures.
[StorageMigration::migrate](../../src/node/history/StorageMigration.cpp)
without pins reports `5 -> 5` only for an already current installation.
It checks the schema, manifest, network, protocol and genesis identity.
This compatibility check does not replay blocks or repair damaged data.

## Offline storage migration

Stop other writers and keep a separate copy of the original directory.
Use a trusted source independent of the files under inspection for both
IDs. For a complete schema 4/4 `nodo/0.13` history, run the following
commands with those IDs in `GENESIS` and `TIP` and the copy in `OLD`.

```bash
nodo verify-history "$GENESIS" "$TIP" "$OLD"
nodo storage migrate --trusted-genesis "$GENESIS" --trusted-tip "$TIP" --data-dir "$OLD" --json
nodo storage verify-migration --trusted-genesis "$GENESIS" --trusted-tip "$TIP" --data-dir "$OLD" --json
```

The first command only replays history. The second installs two immutable
generations under `migrations/`. To stop after the first, add `--archive-only`
to both storage commands. Repeat without that option to install and verify
the projection. A request to downgrade a complete installation fails.
Verification does not perform recovery. An identical installation reports
`changed=false`.

* Generation 1 encodes the tip obtained by replay under the original rules.
  The source schema, genesis, manifest, ordered signed artifacts with their
  QCs and any stored governance decisions remain in place. The receipt
  commits to the exact bytes. The verifier authenticates policy 1 evidence
  against historical proposals and votes before projecting anything.
* Generation 2 encodes the typed governance and staking domains defined in
  [ADR 0016](../spec/adr-0016-runtime-binary-profile.md). It preserves
  account balances, supply, staking positions, proposal IDs, treasury
  obligations and unaffected domains. Both images must decode canonically
  and reproduce their roots. Only the original root has a certificate.
  No projected record can authorize a historical decision or a signature.

The old headers had no V1 rule-set field. Their receipts identify the
exact compiled codec and policy with separate genesis-bound development
fingerprints. A schema 5 projection never changes the original directory
schema or creates stake lots. It cannot authorize `nodo/0.18` execution.
Normal startup refuses
directories containing migration data.

### V1 boundary

The [V1 verifier](../protocol/v1-verification.md) uses the same journal.
At the finalized height immediately preceding activation, it checks the
old-rule QC, active version and rules, governance schedule, successor fields
and all three [ADR 0010](../spec/adr-0010-protocol-upgrades.md) commitments.
Only the installed storage rehearsal matches. The archive contains the
ordered canonical V1 leaves. The second image contains length-prefixed
kind 13 pages with proofs. The adapter checks every decoded leaf, restores
the state, audits supply and requires the same active set and root.
Each image is bounded to 64 MiB. Unsupported commitments or larger images
stop installation. The node cannot execute or sign the successor.
Live activation and the first new-rule block remain gated by roadmap 7.1.

### Publication and recovery

The writer holds the history lock through replay and publication.
`N.state` is immutable and `N.nodo` binds its hash, parent manifest,
chain, genesis, height, block, historical bytes, rule selection, transition,
codecs, supply and both roots. Only `current.nodo` selects a generation.
The [journal](../../src/node/history/MigrationJournal.cpp) derives every
path and expected byte from trusted replay.

| Durable phase in `pending.nodo` | Recovery check |
| --- | --- |
| `PREPARED` | Confirm the exact transition and predecessor. Reuse an existing image only if it matches replay. |
| `IMAGES` | Read the image back and persist the deterministic receipt. |
| `VERIFIED` | Recheck the source, images and receipts. Atomically replace the manifest or recognize its completed replacement. |
| `PUBLISHED` | Verify the selected generation before retiring the journal durably. |

After interruption, rerun the same migration with the same pins. A V1
reload also resumes a durable intent before returning a usable context.
Before the first journal rename only an explicit request can begin the
installation. Retrying a completed step never applies its transition twice.
If verification reports damage, preserve all files including the journal,
check the independent pins and recover an intact copy. Never edit receipts,
clear a pending marker by hand or use an image as a substitute for history.
The [failure tests](../../tests/node/history/StorageMigrationTests.cpp)
terminate the writer across both generations and during recovery.

Keep incompatible data intact. Initialize a **different** directory with
a compatible genesis and obtain compatible finalized history from the
same network and genesis. Editing version fields cannot convert signed
records. Key encryption migration is a separate operation described in
[Key management](../security/key-management.md).

## Data directory

[NodeDataDirectory::initialize](../../src/node/NodeDataDirectory.cpp)
creates the directory tree, writes the schema, builds genesis and writes
the manifest last. With an existing manifest it validates the schema and
manifest and compares the genesis ID. A matching directory reports
`already initialized`. This check does not replay the chain. Without a
manifest the initializer takes the new-directory path, even if files
remain. Never use `init` to repair a damaged directory.

In the table, `G/` means the root for a genesis-based history and
`bootstrap/<checkpoint-id>/` for an installed checkpoint. The root
manifest selects exactly one generation. Only entries marked `G/` and
the active store follow that selection.

| Path relative to the data directory | When and why it exists |
| --- | --- |
| `storage_schema.nodo`, `genesis.nodo`, `manifest.nodo` | Created at initialization. The manifest pins network, chain ID, protocol, genesis ID, latest height, block hash, state root, counts and timestamps. |
| `peers/local_peer.nodo`, `G/runtime/runtime_snapshot.nodo` | Peer metadata and a runtime summary. Replay starts at the authenticated base selected by the manifest. |
| `peers/peer_exchange_candidates.conf` | Cached candidates accepted by the peer exchange service. |
| `G/runtime/consensus_round.nodo` | Initial consensus round and subsequent recovery state. The V3 format adds a valid-value reference. A round without one keeps its V2 bytes. |
| `G/runtime/consensus_round.nodo.proposal` | Unsigned content of this node's latest proposal, saved before signing so a retry signs the same header. Entries for another height or round are ignored. |
| `runtime/signing_guard.nodo`, `runtime/signing_guard.nodo.lock` | Default double-sign guard of the validator key and its persistent lock file. Never delete or restore an older copy. `node run --signing-guard PATH` shares one guard between processes. |
| `G/runtime/consensus_round.nodo.valid-<sha256>` | Block and PREVOTE certificate of the current valid value, named by the SHA-256 of the file. Written before the round file names it. Unreferenced files are removed by a later save or at startup. |
| `runtime/certified_alarm.nodo`, `runtime/certified_alarm.guard` | Active [certified block evidence](#certified-execution-barrier). Preserve both files for investigation. |
| `runtime/certified_alarm.<alarmId>.resolved` | Archived evidence after verified reconciliation. |
| `keys/key_<id>.nodo`, `keys/index.nodo` | Local key files and index created separately from initialization. |
| `mempool/tx_<id>.nodo` | Persisted pending transactions. |
| `G/blocks/block_<height>.nodo` | Finalized artifacts after the base, including the block, QC, finality record and execution data. The base has no artifact file. |
| `bootstrap/<checkpoint-id>/header.nodo` | Canonical block header at the pinned height, stored separately from every block body. |
| `bootstrap/<checkpoint-id>/history/` | Original checkpoint with its PRECOMMIT quorum certificate and kind 324 snapshot, outside rolling retention. The manifest records the local acceptance time and the hash of the exact checkpoint proof. |
| `blocks/store/` or `bootstrap/<checkpoint-id>/store/` | Disk indices and records for blocks by height and hash, transactions by ID, finalization, validator changes, state roots, supply deltas, and crash-safe A/B authenticated tip protocol state (`tipstate.a` / `tipstate.b` and append-only `tipstate.pages`). |
| `indices.clean` in the active store | Local metadata for reopening dense, synchronized indices. A missing or stale marker triggers a full index scan. |
| `history.write.lock` | A persistent file used for an exclusive OS lock during initialization, recovery, replay or publication. The OS releases ownership when the process exits. Leave the file in place. |
| `migrations/` | Offline generation images, receipts, selected manifest and any pending migration journal. |
| `finalization.commit.pending` | Checksummed V3 finalization journal. Keep this file for recovery. Existing V1 and V2 records have separate recovery paths. |
| `G/runtime/fast_sync_snapshots/<height>.fastsnap`, `G/runtime/fast_sync_snapshots/latest` | Derived cache and latest-height pointer. Automatic publication occurs at validator epoch boundaries and uses the finalized block timestamp. |
| `G/runtime/epoch_snapshot_manifest.nodo` | Written when the published tip includes an epoch snapshot digest. |
| `G/runtime/epoch_monetary_report.nodo`, `G/runtime/epoch_treasury_report.nodo` | Monetary and treasury reports derived from finalized history after each publication. |
| `G/runtime/epoch_reports.cursor` | Disposable cache binding the reports to a chain, replay base, tip and governance execution count. |
| `runtime/governance_lifecycle/`, `runtime/pruned_blocks/` | Created at initialization. Their presence alone indicates neither lifecycle persistence nor body deletion. |
| `runtime/pending_slashing_evidence/<id>.evidence` | Evidence awaiting inclusion. |
| `sync/checkpoint.conf` | Optional progress cursor for persistent block synchronization. |
| `sync/qc/<height>.qc` | Optional finality records saved by finalized-artifact gossip admission. Reload reads the proof in the block artifact. |
| `history/checkpoints/<height>.checkpoint`, `history/snapshots/<height>.snapshot` | Scheduled checkpoints and local snapshot manifests. Older files contain a complete portable snapshot. Conflicting checkpoint IDs are preserved under `history/checkpoints/conflicts/`. |
| `history/snapshots/pages/<hash>.page`, `history/snapshots/pages/publishing` | Immutable data shared by [local snapshots](../development/sync-pruning-snapshots.md#local-snapshot-pages) and the marker for an interrupted publication. |
| `history/archive/commitments/<segment>.segment`, `history/archive/self_audit.nodo` | Segment commitments and local self-audit counters. |
| `history/pruning/manifest.nodo`, `history/pruning/journal.nodo` | History retention policy and interrupted pruning work. |

The genesis file has the wrapper `NODO_GENESIS_DOCUMENT_V3`. Each
validator commits a separate locked allocation. Only the pinned
`nodo/0.13` reader accepts the old `NODO_GENESIS_DOCUMENT_V2` wrapper. For
`testnet-candidate` the node normally loads this copy on restart. Both
local profiles resolve their built-in genesis independently of the copy.
See [Networks and data directory](../operations/networks-and-data-directory.md).

## Checkpoint installation and recovery

Stop the daemon and initialize a separate target at genesis with the
correct network and genesis ID. Obtain a recent `B:ID` from a trusted
channel independent of the source. The local source must supply the
checkpoint, [kind 324 snapshot](../spec/adr-0016-runtime-binary-profile.md#continuation-snapshot-kind-324)
and the finalized artifact at `B` for header extraction. Keep the
source intact. For example, on the same network profile run

```text
nodo checkpoint verify-bootstrap --data-dir TARGET --source-dir SOURCE --trusted-checkpoint B:ID
nodo checkpoint install --data-dir TARGET --source-dir SOURCE --trusted-checkpoint B:ID --height TIP
nodo node reload --data-dir TARGET
nodo checkpoint audit-suffix --data-dir TARGET
```

Replace `B` with the decimal checkpoint height and `ID` with the 64-digit
hexadecimal checkpoint ID. Verification streams successors until the first
missing file. An unreadable, malformed or non-regular file fails verification.
Check the reported height against the intended tip. Verification makes no
claim about heights beyond a gap. Installation defaults to `B` when
`--height TIP` is omitted. An explicit tip must be in `[B, B + 4]` and
every requested successor must be present. Continue normal synchronization
at `TIP + 1`.

[Installation](../../src/node/AuthenticatedReplayBase.cpp) authenticates
the header, checkpoint, snapshot and each certificate. The node executes
the bounded suffix privately and derives its own artifact bytes. Under
the history writer lock it requires a genesis target with no pending
finalization or pruning journal and no certified execution alarm.

1. Stage the exact proof, snapshot and header in `bootstrap/<checkpoint-id>/`.
   Write successor artifacts under that generation and check their bytes
   on readback. The base itself has no body or synthetic transaction rows.
2. Flush the indexes and authenticated tip slot, reload the slot and verify
   it against the chain. Reopen the proof from disk. Write the runtime
   summary, any required epoch cache and the unsigned consensus round at
   the next height. For a nonempty suffix, write and reread the monetary
   and treasury reports and their cursor in that generation. The reports
   cover the finalized blocks above the checkpoint. Importing a remote
   certificate creates no local vote.
3. [Replace the root manifest last](../../src/node/NodeDataDirectory.cpp).
   It binds the checkpoint height, ID, exact proof hash and original
   acceptance time to the published tip. Subsequent artifacts, indexes
   and round state follow this same selection.

After an interruption, stop writers and run `nodo node reload --data-dir TARGET`.
Inspect the manifest through `nodo status --data-dir TARGET` before
deciding whether to retry.

| Recovered state | Action |
| --- | --- |
| Genesis remains published | The original round and signing reservations remain active. Retry installation with a still-current independent pin. The installer isolates incomplete tables, blocks and runtime files under `interrupted-*` inside the unpublished generation. It rejects conflicting proof bytes. |
| The requested generation is published | Check the base and tip against the expected identities and run `nodo checkpoint audit-suffix`. Reload revalidates the proof at its recorded acceptance time even after the initial freshness window expires. |
| Missing manifest, inconsistent proof, failed readback or unexpected tip | Keep signing stopped. Preserve the complete directory, including recovery state. Restore the exact authenticated files from an intact backup or recover in a separate target with a fresh independent pin. Never select a generation by its directory name alone. |

**Replacing old pins.** Kind 313 lacks the score table, participation
rows and archive frontier. Neither the QC nor a cached tip authenticates
invented defaults. Preserve the historical files and their original pins.
On a separate current installation, replay verified finalized history
from genesis or from an independently authenticated kind 324 base.
Use `nodo checkpoint backfill` for missing scheduled checkpoints with
intact suffixes. Verify the rebuilt checkpoint, snapshot, predecessor
links and exact finality evidence against the authoritative history.
The new digest changes the checkpoint ID and all dependent links.
Distribute the new height and ID through an independent trusted channel.
A recipient must verify the new pin and its freshness before installation.
Never rewrite the old manifest, advance its acceptance time, or reuse the
old ID for different bytes. If verified history or a fresh pin is missing,
keep the old evidence and defer activation.

[Interruption tests](../../tests/node/history/CheckpointInstallCrashTests.cpp)
terminate the installer at fifteen boundaries. They cover generation
directories, the checkpoint, snapshot, header, both successor files,
the synchronized store, both reports, the report cursor and the two sides
of manifest replacement. Three cases stop a second installer while it
syncs the parent of a previously renamed proof, snapshot or header. The
genesis manifest must remain selected through both failures. Each restart
checks the complete selected generation, its accounting and the signing
cursor. A fresh installation does not recover
a validator's previous signing history. Preserve existing signing records
and reconcile them before reusing any validator key.

## Finalized block persistence

[FinalizedBlockStore](../../src/node/FinalizedBlockStore.cpp), sync and
local imports share the [finalization transaction](../../src/node/FinalizationTransaction.cpp).
The manifest selects one committed tip for a single block or an entire batch.
Publication, maintenance and recovery each require the history writer lock.
The daemon releases it between commitment and repeatable work. Recovery
takes the same lock before opening the history tables.

1. Validate the staged chain against the published parent and authenticated
   base. Check each artifact against its block, exact QC, historical validator
   set and supply delta. Recompute the tip state commitment.
2. Durably publish the journal with both manifests, original append boundaries,
   index metadata, artifact hashes, and the prior runtime summary and consensus
   recovery record. The latter can contain signed votes or an outstanding intent.
   Journal V3 also commits the exact bytes of the new summary and unsigned
   round by digest. A restart with the target manifest checks both before
   retiring the journal. A different round at the expected height fails
   recovery. The digests apply only while this append is pending. Once
   published, subsequent votes follow the ordinary durable signing path.
   Earlier journals retain their original checks. This local format
   version leaves the network protocol and historical signatures unchanged.
3. Write the immutable artifacts, append the history tables and indices, and
   flush the inactive A/B state slot and the store. Replace the runtime summary
   and next-height consensus state. Replace the manifest **last**.
4. Remove finalized transactions and superseded sender nonces. CLI and
   offline imports finish maintenance before retiring the journal. The
   daemon first writes `finalization.maintenance.pending` durably with
   the previous height, its block hash and the target manifest digest.
   It can then retire the append journal.
5. The [daemon worker](../../src/node/FinalizationWorker.cpp) processes
   one immutable range after the tick releases its runtime lock. It checks
   the selected manifest and parent hash under the history lock, refreshes
   reports, publishes snapshots and checkpoints, then applies retention.
   A second batch in the same tick drains its predecessor first. The next
   tick waits outside the runtime lock before signing. A restart can
   finish this work even if the append journal has already been removed.

The monetary and treasury reports share a cursor bound to the confirmed
block and both encodings. Verified unchanged files survive retries without
a rename. The writer checks both files and publishes the cursor last.
An interrupted rename still requires the directory durability barrier.

An open chain store can reuse the archive frontier of a verified local
checkpoint. Publication checks the exact predecessor and certificate and
rebuilds each newly sealed segment from finalized blocks. A cold store,
changed directory, interrupted extension or unavailable filesystem watch
requires independent verification. Audits and standalone verification
always reconstruct the commitments from the authenticated base.
After snapshot retirement, independent replay also checks the retained
certificate's round and signer bitmap against the epoch transcript.
Different vote timestamps can preserve participation. Installing a base
still requires its exact pinned proof.

| Visible outcome | Recovery and signing |
| --- | --- |
| Preparation failed with the original manifest | Restore table boundaries and headers, reconcile both lookup indices with the restored block rows, restore the old summary and signed slots, and discard only the new matching artifacts and uncommitted state. A clean rollback permits an exact retry. |
| Publication or rollback remains uncertain | Halt the signer. Even if the target manifest is visible, its durability may still be unknown. Preserve the directory and reload. |
| New manifest is durable but maintenance failed | Keep the new tip in memory and report the committed result with a warning. Suspend signing. Reload verifies the committed records, removes spent transactions before admission and retries maintenance. |
| Optional checkpoint exceeds capacity or lacks a predecessor | Keep the confirmed tip, persist the first deferred height and block dependent pruning. An authenticated reload or subsequent maintenance resumes the missing suffix. |
| Corrupt journal, conflicting artifacts or unexpected manifest | Refuse startup. Preserve the journal, history and signing record together for diagnosis. |

An automatic snapshot removal can leave **two pending journals**. The
[loader](../../src/node/RuntimeStateLoader.cpp) resolves the finalization
boundary first. Under the same history writer lock it finishes or rejects
the pruning transaction, checks its published anchor against the chain
and then retries post-commit work. Repeating a batch checks every
intermediate checkpoint against replay. For an already retired snapshot,
the node reconstructs the commitment in memory and verifies the stored
certificate separately. A second removal cannot inflate the counter.
An interrupted policy-only change follows the same recovery path without
requiring a new finalized block. Signing waits for both journals to clear.

For ordinary transaction recovery, run `nodo node reload` with the
daemon stopped, then `nodo chain audit` for full history or
`nodo checkpoint audit-suffix` for an installed checkpoint before
restarting a halted signer. Never delete a journal to force startup.
A legacy V1 pending journal uses its original compatibility reader. New
publications always use V2.

### Certified execution barrier

A [certified block alarm](../operations/certified-block-alarms.md) takes
precedence over ordinary startup and reload, including full audit mode.
Before executing a certified next block on a staged runtime, the
[verifier](../../src/node/CertifiedBlockAlarm.cpp) checks its parent and
historical PRECOMMIT quorum and writes `runtime/certified_alarm.nodo`
under the history writer lock. This adds one durable preparation and
retirement per successful certified transition on disk. A process exit
during execution leaves the authenticated input available for replay.

On rejection the node replaces the preparation with the diagnostic and
writes a second copy to `runtime/certified_alarm.guard`. Either file
blocks signing and ordinary publication. If the copies disagree, the
operator must recover the original evidence. On successful execution
the verifier retires the preparation before ordinary publication begins.
A later storage error follows the journal rules above.

Only the offline alarm commands may replay through this barrier. Explicit
approval binds reconciliation to one evidence digest. The node verifies
the exact block and QC against replayed history after publication, checks
that both journals are clear, archives the evidence and then retires the
barrier. A process interrupted after the manifest change must reconcile
the same evidence again. The retry checks the committed interval without
appending it a second time.

### Durable file replacement

[AtomicFile](../../src/storage/AtomicFile.cpp) writes an exclusively created
temporary file in the destination directory. The writing handle stays open
through the flush. A failed write, flush or close prevents publication.
[Chain tables](../../src/storage/PersistentChainStore.cpp) keep their dirty
handles until the batch barrier. The separate [V1 history stream](../../src/node/V1ArtifactStream.cpp)
checks any existing append prefix, appends only the missing bytes and
flushes that handle before retiring its redo journal.

| Operation | Windows | Linux and macOS |
| --- | --- | --- |
| Flush a regular file | [FlushFileBuffers](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers) on the writing handle | `fsync` on the writing descriptor |
| Replace an existing name | [MoveFileExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw) with `MOVEFILE_REPLACE_EXISTING` and `MOVEFILE_WRITE_THROUGH` within one directory | Rename within one directory, then synchronize the parent directory |
| Retire a journal | Write-through rename to a fresh temporary name, then delete the retired file | Unlink and synchronize the parent directory |

No path removes an existing destination to make a replacement succeed.
A process interrupted during retirement on Windows can leave a disposable
temporary file. The published name determines whether recovery is pending.

An open destination on Windows can cause either a sharing error or
`ERROR_ACCESS_DENIED`. The latter also occurs for read-only files. Readers
use [delete sharing](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
and coordinate with rename attempts within one process. This coordination
is independent of the exclusive history lock. The [retry policy](../../src/storage/FileReplacement.hpp)
retries sharing and byte-range lock failures. For an ambiguous access denial
during replacement it checks the file type, attributes and delete access
without modifying the file. A reader may already have closed by then.
A read-only destination or denied delete permission fails immediately.

Each failed operation can wait 2, 4, 8, 16, 32 and 64 ms before retrying.
This bounds scheduled backoff to 126 ms per call, excluding operating
system I/O and scheduling time. Exhaustion returns the native error and
paths. A read failure cannot justify replacing a damaged state slot or
quarantining an unreadable pruning journal.

Windows has no portable equivalent of POSIX directory `fsync`. The
[recovery tests](../getting-started/testing.md#storage-durability-checks)
check complete old or new versions after process interruption. Device
write caches, controller firmware and power failure require separate
validation for each supported filesystem.

## What restart checks

| Command | Scope |
| --- | --- |
| `nodo status` or `nodo inspect` | Reads the manifest and checks network, chain ID, protocol and genesis ID against the selected profile. No block replay. |
| `nodo storage status --json` | Reads the manifest, resolves its network's genesis and reports schema, observed storage usage, checkpoints and pruning. The `historyLayout` flag reflects schema support. |
| `nodo node reload` | Reconstructs a runtime and exits. No TCP daemon or signing key is needed. |
| `nodo chain audit` | Loads the runtime and applies additional chain audit checks. |
| `nodo node run` | Starts the daemon with a peer identity. Checks profile compatibility on an initialized directory, loads state, restores pending evidence and checks consensus recovery before operation. |

[CommittedEpochReports](../../src/node/CommittedEpochReports.cpp) projects the
same two files for CLI production, daemon finality, local imports and sync.
The existing epoch-zero format covers the retained finalized range after
genesis or the authenticated checkpoint. Monetary totals use confirmed
supply deltas. Treasury spending uses the approved executions and their
original evidence. The cursor is written last and can be rebuilt.

With finalized deltas, [chain audit](../../src/node/ChainAuditor.cpp) rebuilds
both reports independently and compares them with the persisted files.
The [TCP test harness](../../tests/common/RealTcpNodeTestSupport.hpp) uses
this check too. Ordinary reload without a pending transaction leaves
missing or altered reports visible to the auditor.

A manifest with a stale protocol is rejected by `status`, `node run`,
`node reload` and `chain audit`. For a **local profile**, changing only
the saved local genesis document does not change the built-in genesis.
Use `genesis inspect` to validate that copy separately.

[RuntimeStateLoader](../../src/node/RuntimeStateLoader.cpp) handles interrupted
finalization, reads the manifest and checks the resolved genesis ID, then
recovers pruning before validating pruning metadata. On normal startup
(`RuntimeStateLoadMode::AUTHENTICATED_TIP`), it hydrates the five disk-backed
history indices from the active store, cryptographically authenticates
the persisted tip state (checksum, genesis binding, account sparse Merkle root,
all eight protocol domains, recomputed protocol state root, tip block BLS
quorum certificate, supply delta, next-height validator set projection, and tip
artifact file SHA-256), and applies only incremental blocks if the persisted
state lags the manifest. Corrupt or tampered persisted tip state or tip
artifacts fail closed.

On a current tip the [monetary ledger](../../src/node/MonetaryLots.cpp)
authenticates the live lot index, event directory, burn root and account
root. Restart checks the seed, spendable lots, retained orders and typed
domains. The loader reads old spent rows by key as needed. A portable
snapshot or an explicit audit independently replays monetary events.
The historical reader and its typed
projection use their original seven domains. They cannot supply an
eighth domain when a current tip is incomplete.

For a checkpoint at height **B**, the loader decodes the canonical header
and recomputes the block ID from its height, parent, timestamp, record count
and commitments to records, state, receipts and resource use. It checks that ID against
the pinned checkpoint and verifies the PRECOMMIT votes, the frozen validator
window and the full snapshot. The snapshot binds the checkpoint signer
bitmap and round. The local `checkpointProofHash` additionally binds the
exact certificate because its vote timestamps determine the next BFT time.
The verified score history and current epoch rows allow the next settlement
even at an epoch boundary. The archived subtree roots let the node append
new segment commitments without reading the missing prefix.

The [cooperative protection design](../spec/adr-0018-cooperative-protection.md)
requires a versioned successor snapshot. An installation in the middle
of an hour must restore the same finalized coverage, open work assignments,
consumed proof IDs, unresolved participant cycles and interval budgets
as full replay. Persist the settlement cursor and its links to monetary
lots atomically with the finalized state. Restart must preserve completed
cycles, prevent duplicate payments and retain the evidence for pending
redistribution. Time spent offline adds no coverage by itself. Existing
checkpoint and validator epoch records cannot supply these fields.

The [authenticated header](../../include/core/AuthenticatedCheckpointHeader.hpp)
supplies the parent of **B + 1**. At **B** an identity lookup returns the block
hash, while a body lookup by height or hash returns no result. A base-only
installation has zero block rows. A bounded installation has exactly one
row per successor. Bodies, finality records and supply deltas start at **B + 1**.
State roots include **B**. Validator sets retain their own evidence window through the
next voting height. A tip cache at **S** may lag the manifest at **T**.
The loader opens each index at its original lower bound and applies only
**S + 1** through **T**. The retained body count is **T - B**.

Explicit replay checks every artifact above the authenticated base.
`nodo checkpoint audit-suffix` reports the scope of a partial history.
`nodo chain audit` and `verifyHistorical` require the original history from
genesis. See [checkpoint installation](../development/sync-pruning-snapshots.md#installing-an-authenticated-base).

Before changing any indexed file, the store invalidates the clean marker.
It writes a new marker after synchronizing a dense set of tables. On normal
reopen the store checks the file metadata, headers, boundary entries and
hash lookups. Sparse tables, interrupted commits, inconsistent metadata
and full audits use the scan path. Individual reads still check the selected
records. The marker is a performance hint and provides no consensus authority.

Catch-up opens a view ending at the saved height. Existing published rows
above that height remain on disk while the node validates newer artifacts.
If a required file is missing, restoring the canonical file allows a retry
from the same cursor. Reimporting an older, identical finalized block leaves
the tip and its artifact digest unchanged.

If either tip slot is damaged, normal startup reports the error. Preserve
the directory and replay from the configured base with every canonical
block file above it. A successful replay can repair the tip slots only
after validating the rebuilt runtime against the manifest. The separate
historical verifier never repairs the current store.

The normal loader releases each verified artifact and flushes pending
history every 32 blocks and at the tip. The default block and hash caches
hold up to 256 and 512 entries respectively. The chain also pins the base,
tip and previous block. Older records load on demand. Full artifact audits explicitly
request the complete artifact list and can require memory proportional
to chain length. Monetary reports traverse supply deltas incrementally.
The [paged tip](incremental-state-commitment.md) caps the slot payload at
64 MiB and each row value at 16 MiB. The append file may exceed both.
The finalization journal retains the earlier byte frontier. Recovery
truncates a failed append or verifies the committed generation. Full
history and explicit portable exports still require proportional space.
If another process holds the history lock, retry the operation after it
finishes. A concurrent reload must never truncate an active writer's batch.

The loader applies a recovered round only at the working height.
[NodeOrchestrator](../../src/node/NodeOrchestrator.cpp) additionally requires
readable consensus recovery state. It can replace an older round only if
its height is already finalized. It checks the round, start time and
scheduled proposer before restoring locks and votes. A named valid value
also requires its proof file, whose block must extend the tip and whose
certificate must verify against the frozen set. A successful offline
load alone does not establish readiness to sign.

## Block and transaction indexes

Both lookup tables live beside `blocks.hidx` in the selected store. They are
derived from retained bodies and can be regenerated within schema 5. Neither
the genesis configuration nor the checkpoint proof is a source of synthetic
rows.

| File | Key | Result |
| --- | --- | --- |
| `blocks.hashidx` | Full block hash | Absolute height, checked against the height slot and block frame |
| `records.hashidx` | Ledger record ID or source ID and occurrence number | Absolute height and zero-based position in that block's records |

The [record index](../../src/storage/RecordIndex.cpp) preserves two ordered
lists of occurrences for each key. Ordinary lookup accepts any source ID.
Proof lookup accepts a record ID or a transaction's own ID. A system record
referring to that transaction cannot mask it in a proof. An ID with several
occurrences uses binary search to find the first match inside the reader's
window. The chain checks the position and identity against the selected body
before returning the record. The derived table format `NODTXI02` replaces
the first-match-only `NODTXI01`. On upgrade, opening the store rebuilds the
table from the checked block bodies without changing the canonical ledger.

The [retained history view](../../src/node/history/RetainedHistory.cpp)
applies the same published lower boundary and finalized tip to both tables.
It can identify a known excluded object from its indexed position without
decoding that body. Earlier positions remain available to pinned readers,
replay and audit. V1 keeps local bodies while finalized provider proofs and
archival recovery remain pending in 6.9 and 9B.4.

For a window of `W` blocks at finalized height `H`, the first positive
queryable height is the greater of the first local body above the base
and `H - W + 1`, with subtraction bounded at zero. Genesis remains
independently addressable on a genesis-based chain. At a fixed height,
replacing the pruning manifest changes both lookup ranges together.
Between policy changes, replacing the finalization manifest moves both
ranges with the tip. No partially rewritten table can expose a different
height interval. See [storage mode checks](../getting-started/testing.md#storage-mode-checks)
for rollback, widening, recovery and independent replay.

Each append updates both tables under the history writer lock. Finalization
flushes them with the other history files before publishing the manifest.
A reader pins its visible prefix and consults the layout of the file it opens,
including after a resize. A miss probes buckets without decoding block bodies.
A hit needs at most the selected body. A proof also reads the corresponding
finalization evidence and constructs a Merkle path within that block.

Both tables use open addressing and position-dependent checksums, including
for empty buckets. Resizing writes and flushes a private replacement. Recovery
restores the committed height range before serving queries. A missing, damaged
or obsolete table is reconstructed from retained history. A local checksum
cannot establish finality. On a dirty reload the node checks the links to the
authenticated base and tip and audits the mappings before writing a clean
marker. A failed read never triggers an RPC scan or an online repair.

For an explicit audit, stop the daemon and run `nodo chain audit` on a full
history or `nodo checkpoint audit-suffix` on a checkpoint installation.
The store checks every bucket, verifies each retained body and reconciles
all keys and occurrences. A rebuild streams retained history in height
order and uses temporary disk space for the replacement table. A checkpoint or
a gap in storage supplies no body, record or transaction proof for that height.
The [lookup checks](../getting-started/testing.md#indexed-history-checks)
exercise growth, rollback, corruption and restart.

## Committed RPC views

The [RPC publisher](../../src/node/NodeRpcView.cpp) starts with the runtime
authenticated by startup. It checks the finalized height and block identity,
the configured genesis or checkpoint, the tip certificate for a successor
block, and the protocol commitment over accounts and execution domains.
For disk-backed state it also checks the active store, manifest and absence of
pending history rows or an outstanding commit journal. A directory with
uncertain publication must finish recovery before it can serve a newer tip.

The [orchestrator](../../src/node/NodeOrchestrator.cpp) and
[daemon](../../src/node/NodeDaemon.cpp) publish after consensus, sync and
import processing. Embedded writers call `publishCommittedView()` while
they hold the runtime writer mutex after a completed operation. The call
returns false on rejection and leaves the last authenticated state available.
When the writer halts, the operational status can report the halt while
queries continue to identify the last safe tip. An alarm arriving after
the halt remains visible. Reusing a view requires the same genesis and
authenticated base, including its finality evidence.

A new tip shares persistent maps, vectors, Merkle paths and disk history with
the writer. The publisher primes the account cache before making the version
visible. At a fixed height only the mempool, peers, round and other operational
observations are refreshed. The writer replaces one atomic shared pointer.
Readers retain their own reference until the response is built. No reader
takes the runtime mutex, including while checking certificates, building
proofs or serializing JSON. The store briefly serializes access to shared
file cursors. Block and finality payloads are hashed and decoded after the
reader releases those cursors.

A slow reader can finish against its original version while another request
sees the next finalized height. The [indexes](#block-and-transaction-indexes)
can already contain a later row. The chain limits its visibility to the
pinned prefix. Diagnostics that need live files compare the manifest and
journal with the captured version before and after reading. A changing
directory yields a retryable error or omitted storage metrics.

The view authenticates local state. A remote client must independently verify
the commitments and finality evidence it relies on. Operational observations
such as peer counts and pending transactions are local to the node.

## Mempool persistence

[PersistentMempoolStore](../../src/node/PersistentMempoolStore.cpp) reads
the pending `.nodo` files separately, checks signatures and chain binding,
then applies admission against the rebuilt accounts, historical flat fee
and next price from the finalized parent. It stages the new queue before
publishing it. Stale nonces, underpriced offers and dependent nonce suffixes
can be dropped during repricing. A cleanup failure leaves those files for
a later retry. Invalid files can still fail reload. An absent mempool
directory counts as empty.

Fee replacement checks the queue that would remain after admission.
A later order may explicitly name a change lot derived from the old
transaction ID. Reject a local replacement that would invalidate that
spend. If a peer finalizes a different order at the same nonce, retain
independent successors up to the first missing change input. Retire the
dependent suffix from the highest nonce down before removing the competing
order, so interrupted cleanup can derive the same missing inputs. See
[Sync, pruning and snapshots](../development/sync-pruning-snapshots.md)
for retention limits.
