# Incremental development state commitment

The development runtime uses a compact binary sparse Merkle tree for account
and validator stake roots. Its 256-bit keys are `crypto::Hash256` values, read
most significant bit first. Account and validator addresses are hashed to keys.
An embedded NUL is invalid because it could alias another text address.

The tree is a persistent binary Patricia tree. A live key has one leaf, and
each divergence has one branch. Skipped levels are reconstructed with the same
default hashes as the former full-depth tree. A tree with `n > 0` leaves has
exactly `2n - 1` reachable nodes. Nodes are immutable and shared between
copies. `update` and `erase` create only nodes along the affected path and
publish the new root after all hashing succeeds. The compact tree preserves
the 256-step sparse proof structure.
Hash domains and encoded leaves follow the current [runtime binary profile](../spec/adr-0016-runtime-binary-profile.md).
Do not reuse pre-migration roots or proof bytes. The all-zero
and canonical empty-leaf hashes cannot be stored as real leaf values.

`AccountStateView` stages the tree update before changing its account map.
`ValidatorRegistry` does the same for registration, stake change, restoration
and key rotation. A rotation removes the old key and inserts the new key in a
staged tree. Status-only changes do not alter the validator stake leaf, whose
payload commits only the address and consensus weight. A calculated root is
read from the current view or registry in constant time. Account and validator
proofs traverse the retained tree. Sparse proof verification checks the exact
binary key, claimed leaf value, 256 path directions and root.

## Development profile `nodo/0.18`

The [state root](../../src/core/StateRootCalculator.cpp) still has nine
ordered leaves. Position zero holds the account SMT root. Positions 1–8
hold `burns`, `coin_lots`, `governance`, `slashing`, `staking`, `supply`,
`validator_weights` and `validators`, in that order. The supply encoding
and the 32-byte validator weight SMT root keep their prior representation.
Each remaining leaf contains a fixed-width summary for its domain.
[Execution](../../src/node/ProtocolTransactionDomainExecutor.cpp) shares
immutable versions through preview, validation, replay and persistence.

### Tree and proof rules

Use the [binary profile](../spec/adr-0016-runtime-binary-profile.md) for
`H`, integers and length-prefixed strings. Hashes are raw 32-byte values.
The [compressed binary tree](../../src/core/DomainTree.cpp) partitions
routes by the first differing bit, numbered from the most significant bit
of the first byte. The zero child is on the left. A row key is at most
65,535 bytes. A value is at most 16 MiB. The byte counter sums value
lengths only. Reject a different key at an occupied route, impossible
counts, overflow or a child split at or above its parent.

```text
route     = H("DOMAIN/KEY/018", key)
valueHash = H("DOMAIN/VALUE/018", value)
empty     = H("DOMAIN/EMPTY/018", "")
leaf      = H("DOMAIN/LEAF/018", route || valueHash || u64(len(value)))
child     = hash || minimumRoute || u64(count) || u64(bytes) || u16(split)
branch    = H("DOMAIN/NODE/018", u16(split) || leftChild || rightChild)
summary   = "NDT018" || str(domain) || u64(count) || u64(bytes) || root
```

A leaf has split 256. An empty tree has zero rows and bytes. The summary
is 58 bytes plus the domain name. Insertions, replacements and deletions
copy one path. A deletion collapses a branch with a single remaining child.
The resulting root depends only on the final key/value set. The longest
path contains 256 branches, regardless of insertion order or row count.
The number of visited branches can increase up to that bound.

An inclusion proof carries the terminal route, value hash, length and
the sibling descriptor at each visited split. For absence the same search
must end at a different route or at the empty tree. Reconstruct the leaf
and branches in reverse order using the requested route. Compare the entire
expected summary, including the domain, counters and root. The client
still needs the path from that summary to a trusted finalized header for
[roadmap 5.10](../roadmap.md).

### Directory and row keys

Tags below are single ASCII bytes. An index or height is `u64`. IDs are
raw hashes. Each row retains the existing typed field encodings.

| Tree | Key and payload |
| --- | --- |
| `accounts` | Address to balance and nonce. Restoring live accounts must reproduce the separate SMT. |
| `burns` | Burn ID to record, height to count and sorted deposit burn IDs, `m` to count, slash count and framed archive length. |
| `coin_lots` | `s` to genesis seed, `e` plus ordinal to kind 325 event frame, `t` plus transaction ID to event key, `r` plus lot ID to reservation or consumption evidence, `m` to the monetary summary. |
| `@coin_live` | Spendable ID to owner and amount, `o` plus ordinal to an empty value for each retained signed order or decision. |
| `governance` | `P` plus proposal ID to proposal fields, `V` plus proposal ID and voter to ballot, `A` or `Q` plus index to applied or queued change. |
| `slashing` | Penalty ID to canonical decision. |
| `staking` | `A` plus address to account, `P` plus position ID to position, `L` plus lot ID to backed lot, `E` plus index to lifecycle event. |
| `validators` | Address to canonical validator entry. |

The [monetary summary](../../src/node/MonetaryLots.cpp) commits event count,
archive length, last event height, 128-bit cumulative issuance and destruction,
locked principal, deposits, pending fees, treasury spending, live-tree root,
burn-tree root and account SMT root. The first three fields are `u64`.
Wide totals are high word then low word. Monetary amounts keep their checked
encoding. Neither physical references nor cache counters enter this row.
The genesis seed is checked against the node's pinned configuration.

### Persistence, retention and recovery

[Tip slots](../../src/storage/TipPages.hpp) use version 2 with a bounded
header, the high-water mark in `tipstate.pages` and a sorted directory of
physical references. Each reference includes offset, size and SHA-256.
An empty reference has all fields zero. Each branch links only to earlier,
disjoint children. Readers authenticate a page against its physical digest
and the parent descriptor when materializing it. The root descriptor is
checked against the finalized state. Old pages are immutable.

Finalization appends only changed rows and ancestors to an existing
generation, flushes them, then publishes the alternate slot and the
manifest under the [finalization journal](../../src/node/FinalizationTransaction.cpp).
Abort restores the prior slot and byte frontier. New readers receive a
new generation token after file replacement or truncation. The active
runtime switches to verified disk-backed history at a batch boundary
after 128 new monetary events or 1 MiB of frames. Earlier readers may
retain their own root. Cold startup restores live accounts, validators,
stake, governance, penalties, spendable lots and retained orders. Spent
IDs and old transfers, burns and rewards can be read by path.

The 64 MiB cap applies to a portable tip image or a slot payload. A page
can hold a 16 MiB value plus its key and framing. A larger logical domain
uses multiple pages. Both codecs enforce the same limits on write and
read. Physical disk usage grows with retained history and superseded
paths. No commitment, fragment or local page is evidence of an independent
archive replica. This implementation authorizes no historical deletion.

### Portable snapshots

When every tree except `accounts` contains at most 65,536 value bytes,
a [snapshot](../../src/node/FastSyncSnapshot.cpp) uses eight standalone
domain objects. Otherwise it carries the eight protocol values and a
stream split into 65,536-byte fields named `@018.0`, `@018.1` and so on.
Only the final fragment may be shorter. Map serialization uses bytewise
name order. Reassembly uses numeric indexes starting at zero.

Stream the seven non-account trees in the table's bytewise key order,
starting with `@coin_live`. For each tree emit `u64(rows)` then `str(key)`
and `str(value)` for each row in strictly increasing route order.
Accounts retain their own ordered section. Verification rebuilds the trees
and independently replays all original monetary frames, checks the derived
indexes and recomputes the combined root. Explicit exports and audits
therefore scale with the amount of data exported or audited.

The fast snapshot envelope has a 256 MiB cap. The complete continuation
also observes the network's checkpoint budget. A size refusal leaves
the local paged tip usable and defers the optional export. A missing
replacement cannot authorize pruning. Integrity or disk errors still
require recovery. [Checkpoint authentication](../development/sync-pruning-snapshots.md)
remains mandatory. Network acquisition belongs to item 5.3.

### Version boundary

New development histories use `nodo/0.18` from genesis. Existing 0.17
certificates cover the original state. The [offline projection](../development/commitment-migration.md)
retains their authenticated source image and journals the two roots.
Activation on an existing chain requires a finalized upgrade under 7.1.
The normative [V1 reference](../../src/consensus/V1ExecutionTree.hpp)
retains its exact index- and count-bound Merkle hashes. Inserting a key
can change the ranks of its suffix. The development path bound applies
only to the new profile. Replacing V1's ordered commitment would require
a separate rule version, new proofs and new authenticated checkpoints.

## Measurements

Reproduce the checks with a configured build. The extra environment
variable requests the two largest trees. The default CI run stops at
4,096 entries to limit the memory used by the full reference maps.

```powershell
ctest --test-dir build -V -R 'node_IncrementalCommitmentBenchTests|node_IncrementalStateHotPathTests'
$env:NODO_LONG_DOMAIN_BENCHMARK = '1'
ctest --test-dir build -V -R '^core_DomainTreeTests$'
Remove-Item Env:NODO_LONG_DOMAIN_BENCHMARK
```

### Signed transitions

[The execution benchmark](../../tests/node/IncrementalCommitmentBenchTests.cpp)
splits the same debit over eight blocks. Initial nonces compensate for
the operation count. A ninth block normalizes the remaining spendable
lot. The next signed transaction, account root, nonce, lot ID, supply,
price and height must agree in all three runs. The burn summary stays at
63 bytes. These Windows Debug results are medians of eleven samples in
microseconds, measured with a single CTest worker. Preview includes execution. Columns measure separate
operations and cannot be added to estimate block time.

| Prior user burns | Preview | Routed execution | Two burn updates | Combined root update | Burn proof | Branches |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 2,217.0 | 1,426.0 | 216.0 | 47.0 | 3.7 | 5 |
| 256 | 2,703.5 | 1,661.4 | 317.8 | 51.2 | 6.0 | 7 |
| 4,096 | 2,813.7 | 1,784.2 | 409.8 | 46.7 | 4.6 | 12 |

The test checks receipts and state against genesis replay, reconstructs
the typed domains from the signed archive and compares each tree with
an [independent implementation](../../tests/common/DomainTreeReference.hpp)
that sorts routes, partitions ranges and encodes hash preimages directly.
It also exercises increasing and decreasing burn ID order, segmented
snapshot import and execution of the next block.

### Row insertion and proof generation

[The tree benchmark](../../tests/core/DomainTreeTests.cpp) clones the same
immutable base for each of 64 insertions per position. Entries carry 96
value bytes. The three positions refer to the beginning, middle and end
of the original key order, before route hashing. Each position includes
an independent full reconstruction outside the timed region. Timings
below are means in microseconds, in that order, from a Windows GCC
`-O2` build during a parallel test run. Counts are the worst observed
over the three positions.

| Prior rows | Update and root read | Proof generation | Max hashes | Max branches |
| ---: | ---: | ---: | ---: | ---: |
| 16 | 9.83 / 9.84 / 5.78 | 1.45 / 1.31 / 0.74 | 10 | 7 |
| 256 | 16.70 / 16.67 / 17.43 | 1.78 / 1.68 / 2.22 | 14 | 11 |
| 4,096 | 23.10 / 15.60 / 16.01 | 1.84 / 1.19 / 1.16 | 19 | 16 |
| 65,536 | 24.39 / 35.03 / 36.20 | 1.87 / 2.74 / 2.36 | 22 | 19 |
| 1,000,000 | 45.76 / 28.30 / 26.93 | 3.97 / 1.68 / 1.44 | 26 | 23 |

Timing varies with path length, I/O and scheduling. The deterministic
limit is three leaf-related hashes plus at most 256 branch hashes per
inserted row. A transfer changes multiple rows. The million-row run
measures a single domain. The phase 3 exit gate separately requires
one million blocks and one million accounts.

[The persistent test](../../tests/node/IncrementalStateHotPathTests.cpp)
checks 256 consecutive certified transfers, caps each append in this
fixture at 128 KiB, and compares reload and replay at heights 16 and 256.
At height 256 the parallel suite measured 76.7 ms for authenticated
reload and 4,863.3 ms for full replay on Windows.
[Storage tests](../../tests/storage/IncrementalTipStateTests.cpp) cover
image and object limits, truncated or substituted pages, rollback after
a second interruption, and recovery of a tree larger than 64 MiB. The
[migration test](../../tests/node/history/CommitmentMigrationTests.cpp)
compares both generations after each of 63 forced process interruptions
in a Windows run.
