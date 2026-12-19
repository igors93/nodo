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
| Wire protocol | `nodo/0.14` for the runnable network profiles | [config::kProtocolVersion](../../include/config/ProtocolVersion.hpp) |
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

**There is no in-place directory upgrade.** Versions 1 and 2 predate the
runtime binary profile. Version 3 used the previous proposal signature and
evidence format. Version 4 committed governance descriptions in state roots.
Version 5 commits typed outcomes. Historical validation must reproduce the
original rules and bytes. Rewriting a version 4 marker changes neither the
genesis binding nor the roots certified by the old signatures.
[StorageMigration::migrate](../../src/node/history/StorageMigration.cpp)
checks the schema file alone. `nodo storage migrate` reports `5 -> 5` for
the current schema and rejects older versions. It does not validate the
manifest, convert data, reconstruct missing files or create a history tree.

For an intact schema 4 directory, `nodo verify-history GENESIS_HASH TIP_HASH DATA_DIR`
requires independent pins of the historical genesis and final block. It
replays the original history and reports the certified state root and its
typed projection. The projected root is a calculation for inspection.
Existing certificates still cover only the original root. This command
leaves the directory unchanged. See [ADR 0016](../spec/adr-0016-runtime-binary-profile.md).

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

| Path relative to the data directory | When and why it exists |
| --- | --- |
| `storage_schema.nodo`, `genesis.nodo`, `manifest.nodo` | Created at initialization. The manifest pins network, chain ID, protocol, genesis ID, latest height, block hash, state root, counts and timestamps. |
| `peers/local_peer.nodo`, `runtime/runtime_snapshot.nodo` | Peer metadata and a runtime summary. Replay reconstructs the chain from genesis. |
| `peers/peer_exchange_candidates.conf` | Cached candidates accepted by the peer exchange service. |
| `runtime/consensus_round.nodo` | Initial consensus round and subsequent recovery state. |
| `keys/key_<id>.nodo`, `keys/index.nodo` | Local key files and index created separately from initialization. |
| `mempool/tx_<id>.nodo` | Persisted pending transactions. |
| `blocks/block_<height>.nodo` | Finalized artifacts from height 1, including the block, QC, finality record and execution data. Genesis has no height-0 artifact. |
| `finalization.commit.pending` | Temporary finalization journal. |
| `runtime/fast_sync_snapshots/<height>.fastsnap`, `runtime/fast_sync_snapshots/latest` | Derived cache and latest-height pointer. Automatic publication occurs at validator epoch boundaries and uses the finalized block timestamp. |
| `runtime/epoch_snapshot_manifest.nodo` | Written when the single-block store receives an epoch snapshot digest. |
| `runtime/epoch_monetary_report.nodo`, `runtime/epoch_treasury_report.nodo` | Reports written after CLI block production. |
| `runtime/governance_lifecycle/`, `runtime/pruned_blocks/` | Created at initialization. Their presence alone indicates neither lifecycle persistence nor body deletion. |
| `runtime/pending_slashing_evidence/<id>.evidence` | Evidence awaiting inclusion. |
| `sync/checkpoint.conf` | Optional progress cursor for persistent block synchronization. |
| `sync/qc/<height>.qc` | Optional finality records saved by finalized-artifact gossip admission. Reload reads the proof in the block artifact. |
| `history/checkpoints/<height>.checkpoint`, `history/snapshots/<height>.snapshot` | Scheduled checkpoints and full snapshots. Conflicting checkpoint IDs are preserved under `history/checkpoints/conflicts/`. |
| `history/archive/commitments/<segment>.segment`, `history/archive/self_audit.nodo` | Segment commitments and local self-audit counters. |
| `history/pruning/manifest.nodo`, `history/pruning/journal.nodo` | History retention policy and interrupted pruning work. |

The genesis file has the wrapper `NODO_GENESIS_DOCUMENT_V2`. For
`testnet-candidate` the node normally loads this copy on restart. Both
local profiles resolve their built-in genesis independently of the copy.
See [Networks and data directory](../operations/networks-and-data-directory.md).

## Finalized block persistence

[FinalizedBlockStore](../../src/node/FinalizedBlockStore.cpp) journals the
target, writes the artifact and asks the data directory to update the
runtime summary, fast-sync cache, consensus recovery state and manifest.
It then removes finalized mempool entries and clears the journal. The
checkpoint and configured pruning paths run after publication.

[AtomicFile](../../src/storage/AtomicFile.cpp) uses a temporary file and
rename for individual replacements, with file and directory `fsync` on
Unix and Apple platforms. Windows lacks equivalent explicit flushes here.
The writes span multiple files. Recovery checks whether the manifest
published the journal target, conditionally completes mempool cleanup and
removes the journal. It cannot restore every interrupted write. A pruning
error can surface after the manifest advances. Preserve the files and
investigate before resuming a signer (roadmap 3.6–3.7 and 4.2).

## What restart checks

| Command | Scope |
| --- | --- |
| `nodo status` or `nodo inspect` | Reads the manifest and checks network, chain ID, protocol and genesis ID against the selected profile. No block replay. |
| `nodo storage status --json` | Reads the manifest, resolves its network's genesis and reports schema, observed storage usage, checkpoints and pruning. The `historyLayout` flag reflects schema support. |
| `nodo node reload` | Reconstructs a runtime and exits. No TCP daemon or signing key is needed. |
| `nodo chain audit` | Loads the runtime and applies additional chain audit checks. |
| `nodo node run` | Starts the daemon with a peer identity. Checks profile compatibility on an initialized directory, loads state, restores pending evidence and checks consensus recovery before operation. |

When replay yields finalized supply deltas, the CLI's
[chain audit](../../src/node/ChainAuditor.cpp) requires both epoch reports
and compares them with reconstructed results. The
[block production command](../../src/app/CommandLineInterface.cpp) writes
the reports **after** committing the block. A report error can therefore
leave the tip advanced. Daemon finalization and live block sync do not
refresh these files. A node can replay successfully and fail the CLI audit
because its reports are missing or stale. The [TCP test harness](../../tests/common/RealTcpNodeTestSupport.hpp)
uses the development audit that skips persisted reports.

A manifest with a stale protocol is rejected by `status`, `node run`,
`node reload` and `chain audit`. For a **local profile**, changing only
the saved local genesis document does not change the built-in genesis.
Use `genesis inspect` to validate that copy separately.

[RuntimeStateLoader](../../src/node/RuntimeStateLoader.cpp) handles interrupted
finalization, reads the manifest and checks the resolved genesis ID, then
recovers pruning before validating pruning metadata. It starts from genesis,
validates and replays every finalized artifact through the manifest height
and checks the resulting tip hash and protocol state root. Missing artifacts,
invalid finality data and replay mismatches fail the load. Checkpoints and
snapshots cannot replace this history.

The loader applies a recovered round only at the working height.
[NodeOrchestrator](../../src/node/NodeOrchestrator.cpp) additionally requires
readable consensus recovery state. It can replace an older round only if
its height is already finalized. It checks the round, start time and
scheduled proposer before restoring locks and votes. A successful offline
load alone does not establish readiness to sign.

## Mempool persistence

[PersistentMempoolStore](../../src/node/PersistentMempoolStore.cpp) reads
the pending `.nodo` files separately, checks signatures and chain binding,
then applies admission rules against the rebuilt accounts, effective fee
and pending transactions. Invalid files or rejected transactions can fail
reload. An absent mempool directory counts as empty. See
[Sync, pruning and snapshots](../development/sync-pruning-snapshots.md)
for retention limits.
