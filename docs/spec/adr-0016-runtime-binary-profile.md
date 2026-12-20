# ADR 0016: Runtime binary profile and binary hash identifiers

**Status.** The development network introduced this profile at
`nodo/0.12`, extended signed headers at `nodo/0.13` and separated
governance commitments from presentation at `nodo/0.14`. Profile
`nodo/0.15` added resource metering and full fee burns. Profile
`nodo/0.16` introduced locked bootstrap allocations and a staking domain
that commits the backing for each validator. Profile `nodo/0.17` adds
the authenticated funding ledger, funded governance proposals and the
associated receipt and resource commitments. Profile `nodo/0.18` changes
the execution domain commitments and the encoding of large snapshots.
See [version sources](../protocol/protocol-overview.md#which-version-runs)
for the running build.

## Context

[ADR 0008](adr-0008-canonical-binary.md) and [protocol v1](protocol-v1.md) define
the normative v1 binary encoding under prefix version `1` (`4e4f444f 0001 KKKK`)
and the domain-separated hash rule `H(domain, bytes) = SHA-256("NODO/V1/" ||
domain || 0x00 || bytes)`. Roadmap 2.2 migrated chain commitments to fixed
32-byte `crypto::Hash256` values, but through `nodo/0.11` the development
runtime still kept hash-derived record identifiers as hexadecimal strings and
hashed and signed text-encoded objects (`BlockHeader{...}`, `Transaction{...}`,
`ValidatorVoteRecord{...}`, `NetworkEnvelope{...}`, economic and governance
records, archive records, and checkpoints).

## Decision

The development network adopted version 0 of the binary profile. The
design calls for canonical bytes for hashing and signing, fixed binary
digests and explicit separation from v1. The current implementation has
the following boundaries.

1. **Framing.** [ObjectCodec](../../src/serialization/ObjectCodec.cpp)
   prefixes its objects with `4e4f444f 0000 KKKK`
   (`"NODO" || u16(0) || u16(kind)`). Its [registry](../../include/serialization/ObjectCodec.hpp)
   allocates kinds 1–14 and extensions starting at 256. The same number
   can designate different schemas. Runtime kinds 4, 9 and 12 encode a
   block, double-vote evidence and a finalization record. V1 encodes a
   body, general evidence and a finalized artifact at those numbers.
   V1 kind 15 and runtime kind 318 encode distinct signed proposal headers.
   Top-level decoders for these profiles reject each other's prefixes.
   Individual primitives, nested fields, hash preimages and local file
   wrappers need not carry a top-level prefix.

2. **Hashes and text.** [Hash256](../../src/crypto/Hash256.cpp) holds
   32 raw bytes. The text form uses 64 lowercase hexadecimal digits for
   CLI, RPC, filenames and key-value wrappers. Runtime fields that
   explicitly use `writeAccount` distinguish an address payload
   (`01 || 20 bytes`), an object ID (`02 || 32 bytes`) and a development
   label (`00 || u32(length) || label`). A label that spells a valid
   address or canonical digest is rejected. Development account names
   identify ledger entries. Translating an account name changes its identity.
   UI labels, localized summaries and diagnostic messages are excluded.

3. **Preimages.** The runtime uses `crypto::taggedHash` for transaction
   and block IDs, Merkle commitments and
   [signing digests](../../src/crypto/SigningDomain.cpp). The shared
   `NODO/V1/` hash prefix does not imply matching v1 payloads. For
   example, the runtime hashes the transaction signing payload under
   `TXID` and uses BLS validator signatures. V1 hashes the complete
   signed transaction and requires Ed25519 consensus signatures.
   See [canonical serialization](../serialization/canonical-serialization.md)
   for the field encodings and [cryptography](../crypto/cryptography.md)
   for the address and signing rules.

4. **Compatibility.** The historical change to `nodo/0.12` used
   directory schema 3 and introduced the `NODO_KEY_FILE_V4` wrapper.
   Schema 3 is now obsolete. The [directory schema](../../src/storage/StorageSchemaVersion.cpp),
   [wire version](../../include/config/ProtocolVersion.hpp) and
   [key-file checks](../security/key-management.md#file-compatibility-and-migration)
   are independent. Genesis documents, manifests and finalized artifacts
   also have file-specific wrappers.

## Proposal signatures and slashing evidence in `nodo/0.13`

The runtime uses kind 318 for a signed proposal header. Its 279-byte signing
preimage is the runtime prefix followed by the kind 3 block header as
`u32(length) || header_bytes`. The header bytes are zero-padded to a
158-byte slot. The remaining fields are the 32-byte genesis ID, the 20-byte
proposer address payload, the round (`u64`), the signed proposal time
(`i64`), a valid-round presence
byte, the valid round (`u64`) and the 32-byte PREVOTE QC hash. An absent proof
sets the final round and hash slots to zero. The hash of a present proof is
`H("QC", complete_PREVOTE_QC_bytes)`. Kind 319 identifies the PREVOTE step
and uses the same compact BLS certificate fields as the PRECOMMIT QC.

`SIGN/PROPOSAL` authenticates the preimage with one BLS12-381 proposer
signature. Its canonical signature bundle gives kind 318 a fixed length of
445 bytes. The full kind 7 proposal supplies this signed header followed by
the length-prefixed justification and block. Decoding compares the attached
QC to the signed round and hash and the reconstructed block header to
the signed header. Consensus authenticates the header separately before
decoding the body, so an invalid attachment cannot suppress evidence.
Accepting the complete proposal also requires checking any attached
PREVOTE certificate against the proposed block, its parent and height, an
earlier round and the validator set of that height, even when the receiver
has no lock. See [proposal and lock
checks](../protocol/consensus.md#proposals-and-locks).

Kind 269 evidence contains two complete kind 318 objects in ascending block ID
order, followed by an eight-byte detection time excluded from the evidence ID.
The resulting 906-byte proof is independent of both block sizes. Gossip,
sync, persistent evidence files and ledger records may add their own
framing. A node records its own detection time when it detects or receives a
proof, and keeps the stored proof unchanged when it restarts. Eligibility for a slash and tombstone also depends on the genesis
ID, historical validator set, proposer schedule, signatures, offense age
and prior application.

Wire version `nodo/0.13` and storage schema version 4 introduced these
bytes. The signed header layout is identical in `nodo/0.14`.

## Typed commitments in `nodo/0.14`

All integers use big-endian order. A blob is a `u32` length and exactly
that many bytes. The [action table](../serialization/canonical-serialization.md#governance-and-staking-encodings)
defines kind 321. The target byte is the ordinal in this fixed list,
starting at zero, with no other valid byte.

| Code | Parameter |
| --- | --- |
| 0 | EPOCH_DURATION_SECONDS |
| 1 | MINIMUM_VALIDATOR_COUNT |
| 2 | QUORUM_THRESHOLD_NUMERATOR |
| 3 | QUORUM_THRESHOLD_DENOMINATOR |
| 4 | MAX_TRANSACTIONS_PER_BLOCK |
| 5 | MINIMUM_FEE_RAW |
| 6 | TREASURY_ALLOCATION_BASIS_POINTS |
| 7 | VALIDATOR_REWARD_BASIS_POINTS |

Parameter and treasury actions commit only their voting terms and operands.
A motion commits to the author's substantive bytes with
`H("GOVERNANCE-MOTION", body)`. A different motion must produce a different
transaction. Local titles, translations and explanations have no wire field.
The [presentation code](../../src/node/GovernancePresentation.cpp) renders
the structured snapshot at the CLI and RPC boundaries.

Kind 320 stores three consecutive `u32`-counted sequences. Applied changes
in execution order and pending changes in insertion order each contain blobs
of `proposal_id:hash, target:u8, has_previous:bool, [previous:u64], new:u64,
effective_height:u64, applied_time:i64`. The boolean distinguishes absence
from zero. A pending entry has neither a previous value nor a nonzero time.

The third sequence holds proposals in increasing binary ID order. Each
contains ID, proposer account, action blob, creation height and time, voting
start and end, eligible weight, status byte, tally blob, decision height and
time, execution height and time, outcome byte, treasury unlock height,
pre-spend balance, then a `u32`-counted vote sequence in validator account
order. Heights and weights are `u64`. Times and the balance are `i64`.
The tally holds ID, yes, no, abstain, participating and eligible weights
and quorum and approval booleans. Each vote holds validator account,
choice byte, weight, height, time and transaction ID.

| Outcome byte | Stored status | Meaning |
| --- | --- | --- |
| 0 | 0 pending or 1 active | No decision |
| 1 | 4 expired | No quorum |
| 2 | 3 rejected | Approval threshold missed |
| 3 | 6 executed | Motion recorded |
| 4 | 5 queued | Parameter pending |
| 5 | 6 executed | Parameter applied |
| 6 | 5 queued | Treasury payment authorized |
| 7 | 6 executed | Treasury payment made |

Status 2 is transient. Internal failures 8 and 9 (unknown target and
invalid value) have no admissible proposal and cannot be persisted as
successful decisions. The decoder checks the action, voting window, votes,
recomputed tally, outcome and execution fields. The treasury purpose is
the fixed identifier `TREASURY_SPEND`. [Lifecycle policy 2](../governance/lifecycle-audit.md)
orders events at the same height independently of their displayed names.
Staking kind 322 commits numeric lifecycle actions and structured arguments.
Existing identifiers for burns and archival removals are frozen by type.

The [signing boundary](../crypto/cryptography.md) derives proposal and
vote preimages and optional 32-byte targets from a single typed request.
Nil retains its PREVOTE or PRECOMMIT step. Fixed purpose identifiers and
BLS domain separation bytes have no dependency on diagnostic names.
Signer key aliases locate keys. The verification key binds the watermark.

## Metered blocks and receipts

At `nodo/0.15`, each non-genesis block header (kind 3) appends three
big-endian `u64` values in order. They commit the price per resource unit
derived from the parent, total measured block units and the historical
flat fee component. The block ID covers this suffix. The block (kind 4)
contains the extended header in its existing length-delimited field.
A metered transaction receipt (kind 5) appends its measured units as one
big-endian `u64`, binding that work into the receipts root. Genesis keeps
its original layout. A decoder can identify the old layout, but the
execution profile selects the required layout and verifies the measurements.

Kind 318 now reserves 182 bytes for the block header. This brings the
signing preimage to 303 bytes and the complete signed proposal header
to 469 bytes. A kind 269 proof containing two such headers occupies
954 bytes. The live proposal decoder uses the current width. Historical
evidence is decoded using two 445-byte headers, preserving the original
signature preimages.

The `metered_objects` section of the runtime vectors covers the extended
header, block, receipt, current network envelope, signed proposal header
and evidence. Both profiles have independent votes, QCs and proposals. The earlier `objects`
section preserves the previous encodings. Neither set authorizes switching
a development history to another profile. The `nodo/0.14` and `nodo/0.15`
wire profiles share schema 5 and have incompatible execution rules.

## Locked genesis allocations

Starting at `nodo/0.16` the development profile uses
[`NODO_GENESIS_DOCUMENT_V3`](../../src/config/GenesisDocumentCodec.cpp).
The ceremony issues liquid balances and locked allocations separately.
Each bootstrap validator requires one distinct lot. Its owner must equal
the declared owner and its validator address must derive from the
registered BLS key. The proof of possession authenticates the key.
The agreed genesis ID commits the allocation. A previously registered
public key alone confers no stake.

For runtime kind 289 the fields after the prefix are, in order,

| Field | Encoding |
| --- | --- |
| Validator key | Algorithm tag `u8`, then BLS public key blob |
| Activation epoch | `u64`, exactly 1 |
| Declared stake | `u64` raw units in the development monetary range, at least 1,000,000 |
| Metadata and owner | Two blobs containing the metadata identifier and owner address text |
| Proof of possession | Blob containing the original proof bytes |
| Stake lot ID | 32 raw bytes |
| Lot owner and validator | Two account references, each tag 1 followed by the 20-byte address payload |
| Lot amount | Eight-byte raw amount equal to the declared stake |

Compute `H("GENESIS-STAKE-LOT", owner_ref || validator_ref || amount)`
using the last three fields. A mismatched, zero or repeated ID invalidates
the document. The same owner can fund distinct keys with separate lots.
The genesis supply is the checked sum of all liquid allocations and all
locked lots. A liquid account can spend only its own liquid balance.

[GenesisBuilder](../../src/config/NetworkParameters.cpp) registers the
exact amount of each verified lot. The validation work record counts one
registration and commits the complete validator bytes under
`GENESIS-VALIDATOR`. Its target commits the genesis document under
`GENESIS`. Changing an amount changes the lot ID, genesis ID and genesis
block hash.

[Staking kind 323](../../src/node/StakingRegistry.cpp) retains the counted
account, position and event sequences of kind 322. It adds event tag 10
for a validator registration and an `i64` timestamp at the end of events
3, 4 and 5. The final sequence is a `u32` lot count and the lots in
ascending binary ID order. Each entry contains the ID, owner account,
original validator account, current validator account, registration
boolean, lock height (`u64`), then six amounts. The original amount equals
the sum of the next five amounts in order, active, pending activation,
pending unbonding, withdrawn and slashed. Only the first three remain
locked. A key rotation changes the current validator reference while the
original allocation and identity remain fixed.

## Monetary lot ledger kind 325

From `nodo/0.17`, `coin_lots` is a required state domain between
`burns` and `governance` in byte order. In 0.17 the leaf contained the canonical
[ledger](../../src/node/MonetaryLots.cpp) bytes. The runtime checks the
parent commitment before execution and includes the new domain in
transaction receipts, block roots and continuation snapshots.

The object starts with `4e4f444f 0000 0145`. It contains a length-prefixed
genesis seed, a `u32` event count, then that many frames. The seed contains
the genesis ID, network name, chain ID and two counted lists in genesis
order. The first records each account, amount and nonce. The second records
each stake ID, owner, validator and amount. It must match the independently
configured genesis. Each frame contains a `u8` tag, a `u64` block height
and a length-prefixed payload. Heights never decrease. Within each height
the following groups occur in order.

| Tag | Payload |
| --- | --- |
| 1 | Length-prefixed signed transaction. A treasury execution also records the approved recipient and amount. |
| 2 | One settlement bundle of consecutive length-prefixed work, score, protection epoch and reward records. |
| 3 | Proposal ID and refund boolean in increasing proposal ID order. Rejection burns the deposit. |
| 4 | Encoded burn record for the amount actually slashed, in evidence order. |

The [accounting rules](../economics/coin-lots.md) derive spendable lots,
consumed IDs and reserved balances from these frames. The signed transaction
binds explicit inputs. A transfer without named inputs uses the same
deterministic selection as other debits. Replaying fees closes one fee burn
per nonzero total at each height. Settlement recomputes issuance using
the supply before that block. Restoring a state also checks each balance,
nonce, stake movement, proposal, treasury draw, burn and the live supply
against the other authenticated domains.

This changes consensus even though storage schema 5 is unchanged. Preserve
earlier data directories with their original software. Start a new
development chain for this profile. An account snapshot or a relabeled
`nodo/0.16` manifest cannot supply the signed lineage. The separate pinned
historical reader keeps the old codecs. The kind 325 archive remains
bounded to 16 MiB for both writing and reading.

## Keyed domain commitments in `nodo/0.18`

The [commitment specification](../architecture/incremental-state-commitment.md)
defines the tree hashes, row keys, summary bytes and snapshot fragments.
The outer state tree retains the same nine positions. Six domain leaves
commit fixed-size summaries. The governance evidence digest uses
`H("GOVERNANCE-STATE", summary("governance"))`. Earlier profiles keep
their original digest rules. A [versioned offline projection](../development/commitment-migration.md)
checks the original finalized root and the new state independently.
Activation on an existing chain requires a finalized rule change.

## Continuation snapshot kind 324

[FullProtocolStateSnapshot](../../src/node/history/FullProtocolStateSnapshot.cpp)
starts with `4e4f444f 0000 0144`. Four consecutive byte strings follow,
each prefixed by a `u32` byte length. Their order is fixed.

| Field | Bytes inside the length prefix |
| --- | --- |
| State | Canonical `FastSyncSnapshot` with the finalized timestamp, accounts and protocol domains |
| Validator window | `u64` first height, `u64` last height, `u32` change count (1–4,096), then each `u64` height and length-prefixed `ValidatorsDomainCodec` registry in increasing height order |
| Epoch | [EpochCheckpoint](../../src/node/EpochParticipation.cpp) format 1, at most 60 MiB |
| Archive frontier | [ArchiveFrontier](../../src/node/history/ArchiveFrontier.cpp) sealed count and subtree hashes |

The epoch field begins with `u8(1)` and the `u64` checkpoint height `H`.
A `u32` score count precedes entries in strictly increasing validator
address order. Each entry contains an address account reference, a `u8`
score from 0 through 100 and the `u64` last settled epoch in which the
validator was eligible. The table is empty only during the first epoch.

Next comes a `u32` row count equal to `1 + ((H - 1) mod 43200)`. Each
row in height order contains a 32-byte block ID, a positive `u64` round
and a `u32`-length-prefixed PRECOMMIT signer bitmap. Bit `i mod 8`
of byte `i / 8` represents eligible validator `i` in the frozen set.
Each bitmap must have the exact canonical length and padding, fit the
16,384-byte QC field limit and represent quorum weight. IDs must be
nonzero and distinct. The final row matches the checkpoint QC.

The archive field contains a `u64` segment count `N` followed by one
32-byte subtree root for each set bit of `N`, largest subtree first.
There is no second count. The decoder bounds the field at `8 + 64 * 32`
bytes before parsing. The V1 `archive-index` limit of 1,048,576 leaves
further restricts valid encodings to at most 648 bytes. Folding the
roots from the right and committing the count reproduces the ordered
archive index root.

`snapshotDigest` covers the entire encoding including its prefix, using
indexed `snapshot-chunk` leaves. [Network parameters](../../src/config/HistoryParameters.cpp)
set the complete size and chunk limits respectively to 64 MiB and
16 KiB on `localnet`, 256 MiB and 64 KiB on `localnet-soak`, and
1 GiB and 256 KiB on `testnet-candidate`. Decode must consume all bytes
and reproduce the input exactly when re-encoded.

The [snapshot tests](../../tests/node/history/StateSnapshotTests.cpp)
check non-power-of-two archive roots, score and participation failures,
truncation and rejection of the retired two-field kind 313. Replacing
a prefix or adding empty fields cannot recover the missing evidence.
[Reissue the checkpoint pin](../architecture/storage-and-reload.md#checkpoint-installation-and-recovery)
after independently verifying the regenerated snapshot.

## Replay and migration

1. Normal startup requires schema 5/5 and the current protocol. A mismatch
   stops admission. The schema 5 histories of `nodo/0.14` and `nodo/0.15`
   have no authenticated genesis stake lots. Preserve them separately
   with their matching binaries. There is no retry with an older decoder.
2. For schema 4/4, [verify-history](../architecture/storage-and-reload.md)
   requires trusted genesis and tip IDs from outside the directory. It checks
   the historical network and manifest and replays finalized blocks under
   the original rules. Only this reader accepts `NODO_GENESIS_DOCUMENT_V2`
   for `nodo/0.13`. It reproduces the old 32-bit bootstrap weights for
   signature verification without creating stake allocations.
   Historical kind 297 retains the original proposal
   bytes and treasury purpose. Kind 291 reproduces the old outcome bytes
   exactly, including their frozen punctuation and numeric formatting.
   Historical staking kind 290 and lifecycle policy 1 keep their old IDs.
3. Only after replay agrees with the pinned history, project a private copy.
   Keep proposal IDs and references. Parse canonical numbers, drop presentation
   fields, commit motion bodies, derive typed events and recompute their IDs.
   Encode and round-trip the projected domains and recompute the composite
   root. This offline projection uses staking kind 322. It cannot supply
   the lot commitments required by kind 323. Preserve the old files,
   proofs and signatures byte for byte.
4. The projected root has no finality certificate. The
   [storage journal](../architecture/storage-and-reload.md#publication-and-recovery)
   persists the rule selection and both roots with crash recovery. Item 7.1 must
   authorize the boundary under the old rules and check the new root before
   live activation. Keep historical evidence under its original policy.
   This development migration cannot enable V1 signing or advertisement.

## Verification

Run `python scripts/generate_governance_profile_vectors.py --check` using
the [locked vector tools](../development/python-dependencies.md). The
[Python reference](../../scripts/generate_governance_profile_vectors.py)
constructs [both profiles](governance-profile-vectors.json) independently
of the node. [C++ verification](../../tests/serialization/GovernanceProfileVectorTests.cpp)
reproduces the governance bytes, complete protocol roots, signed header
preimages and BLS checks, including rejection and projected-root cases.
[Presentation tests](../../tests/node/GovernancePresentationTests.cpp)
exercise translated titles, changed actions, signed transactions and roots.

The [runtime vectors](runtime-profile-vectors.json) publish four deterministic
test seeds. Never use these keys for a node. The [Python generator](../../scripts/generate_runtime_profile_vectors.py)
uses the BLS12-381 proof-of-possession suite in py-ecc with the runtime's
domain tags. After installing the [locked vector tools](../development/python-dependencies.md),
run `python scripts/generate_runtime_profile_vectors.py --check`. This
reconstructs the binary objects, verifies each signature and aggregate,
and compares the result with the committed file.

The active registry sorts the four validators by address. Their respective
weights are 4, 3, 2 and 1 million raw units. Each registration carries a
verified proof of possession. At height 1, a round 1 PREVOTE certificate
selects bitmap `0d` with two equal vote timestamps. A round 2 PRECOMMIT
certificate selects bitmap `0b` with three distinct timestamps. Both exceed
two thirds of the weight and identify the same block. The round 2 proposer
signs one header committing to that PREVOTE certificate and a conflicting
header with no justification.

[RuntimeProfileVectorTests](../../tests/serialization/RuntimeProfileVectorTests.cpp)
independently sign and aggregate with BLST, decode the published bytes and
verify the votes, both certificate phases and both proposals. They also
check the historical 906-byte and current 954-byte proofs against the validator set and scheduled
proposer for `nodo-localnet-1` using only the two headers and detection time.
The block is a codec fixture and does not attest to a ledger transition.

Normative Protocol V1 vectors ([v1-object-vectors.json](v1-object-vectors.json),
[v1-conformance-vectors.json](v1-conformance-vectors.json)) remain separate.
`scripts/verify_v1_vectors.py` and `nodo_v1_probe` verify those bytes.
