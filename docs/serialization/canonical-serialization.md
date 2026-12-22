# Canonical Serialization

The live node uses the runtime binary profile in [ADR 0016](../spec/adr-0016-runtime-binary-profile.md).
[Protocol V1](../spec/protocol-v1.md) and [ADR 0008](../spec/adr-0008-canonical-binary.md)
define a separate target. These profiles share binary primitives and a hash
function. Their signed messages and object schemas differ.

## Core rule

A canonical input must round-trip exactly.

```text
encode(decode(bytes)) == bytes
```

The decoder must consume the entire input, enforce its type's limits and
reject invalid fields. [CanonicalReader](../../src/serialization/CanonicalReader.cpp)
provides `readCount(minElementBytes)` to check counts against the remaining
bytes before allocating or looping. Callers must choose the minimum size
and enforce any further limits. The [fuzz targets](../getting-started/testing.md#fuzzing)
cover selected entry points. Complete coverage is open in [roadmap item 2.11](../roadmap.md).

## Runtime binary profile

[ObjectCodec](../../src/serialization/ObjectCodec.cpp) starts an object with
the eight bytes `"NODO" || u16(0) || u16(kind)`. Integers are big-endian.
A length-prefixed byte string has a `u32` length and can contain zero bytes
even when stored in a C++ `std::string`. Opening an object checks its size,
version and kind. Its decoder must still check the fields and trailing bytes.

[Monetary fields](../economics/monetary-policy.md#monetary-values-and-historical-data)
use `writeAmount` and `readAmount`. The high bit of each eight-byte amount
must be zero, preserving the full range and byte order of valid historical
values. Signed timestamps and accounting changes have distinct semantics.

The [runtime registry](../../include/serialization/ObjectCodec.hpp) assigns
kinds 1–14 and extensions starting at 256. A matching kind number across
profiles does not guarantee a matching layout. Runtime kind 4 is a block,
9 is double-vote evidence and 12 is a finality record. V1 uses those numbers
for a body, general evidence and a finalized artifact. Each profile's
decoder rejects the other prefix version. The isolated successor's
[protection evidence](../spec/protection-evidence.md) uses prefix versions
`0x5001` and `0x5002`, and its [genesis and funding evidence](../spec/funding-evidence.md)
uses `0x5101`. Off-chain [payment documents](../spec/payment-requests.md)
use `0x5201`. Both decoders reject all four, and each of these decoders
rejects the others.

[Storage](../architecture/storage-and-reload.md) also uses file-specific
wrappers. The current genesis document uses `NODO_GENESIS_DOCUMENT_V3`.
The pinned historical reader accepts `NODO_GENESIS_DOCUMENT_V2` for
`nodo/0.13`. The manifest uses `NODO_RUNTIME_MANIFEST_V1`.
[FinalizedBlockStore](../../src/node/FinalizedBlockStore.cpp) writes
key-value artifacts containing encoded objects. File headers, directory
schema and wire version are independent.

## Hash-derived identifiers and external text boundaries

[Hash256](../../src/crypto/Hash256.cpp) holds 32 bytes. Its text parser
requires 64 lowercase hexadecimal digits. `writeOptionalHash` writes a
single `00` for absence or `01` followed by the digest. Some fixed-size
schemas reserve space even for absent fields.

`ObjectCodec` uses three account reference forms.

| Tag | Encoding after the tag |
| --- | --- |
| `01` | 20-byte Nodo address payload |
| `02` | 32-byte object ID |
| `00` | Length-prefixed development label. An address or canonical hex digest encoded this way is rejected. |

Protocol identifiers, fixed domain separators and frozen compatibility
tokens have exact wire bytes. Human-readable descriptions of governance
outcomes do not enter the current runtime state.

### Governance and staking encodings

The [current proposal payload](../../src/core/TransactionPayload.cpp)
(kind 321) begins with a `u8` variant and six `u64` fields in order, starting with
start delay, voting period, quorum numerator and denominator, approval
numerator and denominator. Exactly one variant follows.

| Variant | Additional fields in wire order |
| --- | --- |
| 0, parameter change | `u8` target, `u64` new value, `u64` effective height |
| 1, treasury spend | Account reference, eight-byte nonnegative raw amount |
| 2, motion | 32-byte motion commitment |

Changing the motion commitment changes what validators vote on. A
display title or localized explanation is outside the payload.
[Governance state](../../src/node/GovernanceExecutor.cpp) (kind 320)
commits the proposal, status, tally, heights, times, balance, votes and
a single `u8` outcome code. The [code table](../../include/node/GovernanceExecutor.hpp)
assigns 0–9. Decoding checks that the outcome agrees with the record.
Parameter changes use a presence bit for the previous `u64` value and
a required `u64` new value.

[Staking state](../../src/node/StakingRegistry.cpp) uses kind 323 for the
live profile. Each lot binds its ID, owner, original and current validator,
registration flag, lock height, original amount and disposition of all
units. Kind 322 preserves the earlier structured events with a `u8`
action and the previous validator on rotation. It remains available for
offline projection. See the [genesis and lot layouts](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations).

[Burn records](../../src/economics/BurnRecord.cpp) preserve an older
length-prefixed token followed by a `u8` type. Types 0–4 determine the
exact tokens `fee burn`, `slash burn`, `voluntary burn`,
`governance deposit burn` and `penalty burn`, respectively. Binary and
saved-artifact readers reject a token inconsistent with its type.

The [archive registry digest](../../src/archive/ArchiveProvider.cpp)
maps the removal code to an empty token for an active or pending provider,
`signed an invalid archival proof` for invalid proof, and
`persistently failed archival challenges` for repeated failure. These
compatibility bytes are fixed independently of the display language.

## Domain-separated hashing and signing

Both profiles use the same tagged hash.

```text
H(domain, bytes) = SHA-256("NODO/V1/" || domain || 0x00 || bytes)
```

The hash prefix alone cannot identify the protocol. In particular,

- [Transaction](../../src/core/Transaction.cpp) computes the runtime ID as
  `H("TXID", signingPayload())`. Its payload includes a chain ID and
  timestamp. V1 includes the genesis hash and expiry height and computes
  the ID over the complete signed transaction.
- The runtime [block ID](../../src/core/BlockHeader.cpp) is
  `H("BLOCK", header.encode())`. The header commits height, parent ID,
  timestamp, record count, ordered records root and optional state and
  receipt roots.
- [MerkleTree](../../src/core/MerkleTree.cpp) uses separate `record`,
  `receipt` and `state-domain` domains. It prefixes leaves with a `u32`
  index, splits at the largest power of two below the subtree size, hashes
  raw child digests and commits a `u32` count at the root. See also the
  [sparse account and stake trees](../architecture/incremental-state-commitment.md).
- Runtime [aggregate votes](../../src/consensus/ValidatorVoteRecord.cpp)
  sign the height, optional block and parent IDs, round, decision, reason identifier
  and timestamp. Their shared signing payload omits the chain ID and
  genesis hash required in V1 votes.

### Wire identifiers

The vote and QC reason is an authenticated protocol token. Runtime signers
derive it from the step and target presence. A block PREVOTE uses
`runtime-block-pipeline-prevote`, a block PRECOMMIT uses
`runtime-block-pipeline-precommit`, and both nil steps use `nil`. The
phase byte remains 2 or 3 respectively. Only the optional hash fields
select a target. Current vote admission, evidence verification, QC assembly
and QC verification enforce this mapping even when the BLS signature over
a different token is authentic. The binary decoders and raw preimage
helpers preserve the exact reason bytes so the pinned historical reader
can verify old signatures under `VoteProfile::HISTORICAL`. These helpers
neither sign nor confer validity. The current signer derives the token
internally.

[Validator registration and rotation](../../include/core/TransactionPayload.hpp)
carry `ValidatorMetadataId` and, for rotation, `RotationReasonId`. Each is
a length-prefixed nonempty ASCII identifier of at most 256 bytes using
letters, digits, underscore, hyphen, period and colon. The genesis document
retains its historical field name `metadataHash`. No digest conversion or
localized annotation occurs in those fields. Changing an identifier changes
the authenticated request.

## Proposal signatures and evidence

The runtime [signed proposal header](../../src/consensus/SignedProposalHeader.cpp)
uses kind 318. Its 303-byte `SIGN/PROPOSAL` preimage includes the prefix,
the block header's length and zero-padded 182-byte slot, genesis ID,
proposer address, round, proposal time, valid-round flag and value, and
PREVOTE QC hash. An absent valid round requires a zero value and zero hash.
A BLS12-381 signature bundle brings the total to **469 bytes**.

[Proposer equivocation evidence](../../src/consensus/SlashingEvidence.cpp)
uses kind 269. Two signed headers in ascending block ID order fit in
**954 bytes**, including the prefix and detection time. The evidence ID
excludes that time. Neither block bodies nor nested evidence enter this proof.

A [complete proposal](../../src/node/SignedBlockProposalMessage.cpp) also
carries the justification and block. The message checks the block against
the signed header and any PREVOTE QC against the committed round and hash.
Checking that commitment does not establish the QC's authority for the
proposed value. Contextual checks remain incomplete (roadmap 2.13).

## Protocol version history

[ProtocolVersion.hpp](../../include/config/ProtocolVersion.hpp) defines the
wire version and records prior compatibility breaks. The runtime binary
profile began with `nodo/0.12`. Fixed-size proposal commitments changed the
wire version to `nodo/0.13` and the directory schema to 4. Typed records
in `nodo/0.14` introduced [directory schema 5](../../src/storage/StorageSchemaVersion.cpp).
The `nodo/0.15` profile keeps that directory schema and adds
[metered headers and receipts](../spec/adr-0016-runtime-binary-profile.md#metered-blocks-and-receipts).
The `nodo/0.16` profile adds [locked genesis allocations](../spec/adr-0016-runtime-binary-profile.md#locked-genesis-allocations)
and commits staking lots in state. The `nodo/0.17` profile adds the
mandatory [monetary ledger](../economics/coin-lots.md) and includes
`coin_lots` in each user receipt. Directory schema 5 and binary prefix
version 0 remain unchanged. Earlier genesis IDs and state roots are
incompatible.

The development [domain codec](../../src/node/ProtocolDomainCodec.cpp)
encodes the monetary ledger as kind 325. Its genesis allocation bytes
precede a counted sequence of events. Each event stores its type, block
height and length-prefixed payload. The decoder replays signed transactions,
reward evidence, deposit decisions and effective slashes in order and
checks the exact encoding. From `nodo/0.18`, the outer state leaf
commits the [keyed tree summary](../architecture/incremental-state-commitment.md)
of these events and their derived indexes. Kind 325 remains a bounded
archive format. A large portable snapshot uses a canonical row stream.

[Historical verification](../../src/node/RuntimeStateLoader.cpp) requires
a pinned genesis and tip for an intact schema-4 history. It replays
proposal kind 297, governance state kind 291 and staking state kind 290
with the historical bytes, checks the old roots, and computes a separate
typed root from the verified state. This read-only projection preserves
the original signatures and block IDs. It cannot authorize a new tip or
enable live admission of historical payloads. Readers select the profile
from the verified chain context. They never retry with a different codec
after a decode failure.

See [Storage and reload](../architecture/storage-and-reload.md)
for compatibility checks and the limits of `storage migrate`.

## Normative V1 binary format

[V1CanonicalCodec](../../src/serialization/V1CanonicalCodec.cpp) uses
`"NODO" || u16(1) || u16(kind)` for the 15 top-level kinds. V1 specifies
Ed25519 signatures, a 721-byte signed proposal header (kind 15) and
1,459-byte double-proposal evidence (kind 9). Every proposal carries the
[exact parent certificate](../spec/adr-0008-canonical-binary.md#the-exact-parent-certificate),
and the block ID is stable across rounds. The live block pipeline and replay
use the runtime profile. Item 2.1 provides isolated V1 verification.
Signing and advertisement remain disabled pending the activation gates.

The [V1 vector guide](../spec/vectors-v1.md) covers
[object bytes](../spec/v1-object-vectors.json),
[conformance cases](../spec/v1-conformance-vectors.json) and
[proposals, certificates and size limits](../spec/v1-proposal-vectors.json).
The separate [runtime vectors](../spec/runtime-profile-vectors.json)
are checked by the [Python generator](../../scripts/generate_runtime_profile_vectors.py)
with `--check` and [C++ tests](../../tests/serialization/RuntimeProfileVectorTests.cpp).
The generator uses py-ecc and the C++ tests use BLST to reproduce the same
BLS keys, proofs of possession, signed votes, aggregate certificates and
signed proposal headers. See [ADR 0016](../spec/adr-0016-runtime-binary-profile.md#verification)
for the test identities and historical evidence check.
