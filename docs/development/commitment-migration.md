# Project a finalized 0.17 state into 0.18 commitments

This offline C++ procedure preserves a previously authenticated local image.
It creates a reproducible projection for audits. The 0.17 certificate covers
the original block and root only. Activating a new root on an existing chain
requires a finalized upgrade boundary under roadmap 7.1. The migration has
no signing path and writes no node manifest. V1 commitments and the historical
0.13 projection use their existing independent adapters.

## Prepare the source

1. Use the matching **0.17** binary and a trusted genesis to verify the
   history and quorum certificate at a finalized height greater than zero.
   Record the chain ID, genesis configuration ID, height, block hash,
   post-state root and SHA-256 of the canonical encoded certificate. Keep
   the source directory, block and certificate for future verification.
2. Export the verified `PersistedTipState::encode()` bytes. If reading an A/B
   slot through the 0.17 store, use `loadTipState(height)` and recheck the
   selected block hash. A slot header is outside the exported payload.
   Record the SHA-256 of the export independently of the destination.
3. Place a copy named `source-0.17.state` in a separate empty directory.
   The adapter accepts canonical images up to 64 MiB, with eight raw protocol
   domains and a 16 MiB limit per object. Keep the trusted pins outside this
   workspace. The adapter cannot authenticate a QC from its hash alone.

## Install, recover and verify

Use `node/history/CommitmentMigration.hpp`. All inputs to the anchor below
come from the independent finality and export checks above.

```cpp
using namespace nodo::node;
const NodeDataDirectoryConfig workspace(projectionPath);
const CommitmentAnchor anchor{
    "nodo/0.17", chainId, height, genesisId, blockHash, stateRoot,
    certificateHash, imageHash};
const auto installed = CommitmentMigration::install(workspace, anchor);
if (!installed.success) throw std::runtime_error(installed.reason);
const auto verified = CommitmentMigration::verify(workspace, anchor);
if (!verified.success) throw std::runtime_error(verified.reason);
const auto projection = CommitmentMigration::rebuild(workspace, anchor);
```

After a process interruption, call `install` again with the same source and
pins. It acquires the history write lock and resumes the journal from item
3.15. It compares the source again before publishing each generation.
A successful retry of an already complete projection leaves the files
unchanged. Verification rejects a partial installation, inconsistent
journal, replaced files or mismatched pins. Preserve the evidence on a
failure and verify the original history before retrying.

## What the projection authenticates

The adapter calculates the account SMT and historical state root over the
original eight domain values. It checks lot ownership, stake backing,
supply and monetary chain identity. It then constructs the keyed trees,
decodes them through the restart path and requires the original domain
encodings to be reproduced byte for byte. This also checks that the liquid,
locked and deposited balances still account for the same live supply.

| File in `migrations/` | Contents |
| --- | --- |
| `1.state` | Frozen, byte-identical source export |
| `2.state` | Canonical `NODO_COMMITMENT_PROJECTION_V1` summary of the image hash, old and new roots, account root, supply, eight protocol values and physical tree commitments, bounded by 8192 bytes |
| `1.nodo`, `2.nodo` | Linked receipts binding the source, pinned certificate hash, roots, rules and logical commitment versions 17 and 18 |
| `current.nodo` | Atomically published generation pointer |
| `pending.nodo` | Journal while the install is in progress |

The receipt versions describe the commitment profile. The directory schema
is unchanged. Once both generations have been verified, `rebuild` and
`verify` can use the archived `1.state` alone with the independent pins.
If the detached source copy is still present it must also match. Rebuilding
uses the archive to regenerate the tree rows and checks the exact bounded
summary against `2.state`. No single portable image of all projected rows
is needed. The two files and their receipts belong together.

The `node_history_CommitmentMigrationTests` target uses an original 0.17
height-one fixture and interrupts a separate process at each observed
durability event. It compares both recovered generations with an uninterrupted
installation, including the archived image, receipts and published pointer.
