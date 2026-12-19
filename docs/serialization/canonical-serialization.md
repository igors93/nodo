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

The [runtime registry](../../include/serialization/ObjectCodec.hpp) assigns
kinds 1–14 and extensions starting at 256. A matching kind number across
profiles does not guarantee a matching layout. Runtime kind 4 is a block,
9 is double-vote evidence and 12 is a finality record. V1 uses those numbers
for a body, general evidence and a finalized artifact. Each profile's
decoder rejects the other prefix version.

[Storage](../architecture/storage-and-reload.md) also uses file-specific
wrappers. For example, `NODO_GENESIS_DOCUMENT_V2` identifies the genesis
document and `NODO_RUNTIME_MANIFEST_V1` identifies the manifest.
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

Some text still affects authenticated runtime data. For example,
[GovernanceExecutor](../../src/node/GovernanceExecutor.cpp) produces
descriptions that enter state. Treat changes to such text as potentially
consensus-sensitive (roadmap 2.12).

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
  sign the height, optional block and parent IDs, round, decision, reason
  and timestamp. Their shared signing payload omits the chain ID and
  genesis hash required in V1 votes.

## Proposal signatures and evidence

The runtime [signed proposal header](../../src/consensus/SignedProposalHeader.cpp)
uses kind 318. Its 279-byte `SIGN/PROPOSAL` preimage includes the prefix,
the block header's length and zero-padded 158-byte slot, genesis ID,
proposer address, round, proposal time, valid-round flag and value, and
PREVOTE QC hash. An absent valid round requires a zero value and zero hash.
A BLS12-381 signature bundle brings the total to **445 bytes**.

[Proposer equivocation evidence](../../src/consensus/SlashingEvidence.cpp)
uses kind 269. Two signed headers in ascending block ID order fit in
**906 bytes**, including the prefix and detection time. The evidence ID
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
wire version to `nodo/0.13` and the directory schema to 4. Binary prefix
version 0 stayed the same. See [Storage and reload](../architecture/storage-and-reload.md)
for compatibility checks and the limits of `storage migrate`.

## Normative V1 binary format

[V1CanonicalCodec](../../src/serialization/V1CanonicalCodec.cpp) uses
`"NODO" || u16(1) || u16(kind)` for the 15 top-level kinds. V1 specifies
Ed25519 signatures, a 721-byte signed proposal header (kind 15) and
1,459-byte double-proposal evidence (kind 9). Every proposal carries the
[exact parent certificate](../spec/adr-0008-canonical-binary.md#the-exact-parent-certificate),
and the block ID is stable across rounds. The live block pipeline and replay
use the runtime profile. V1 activation remains open in roadmap item 2.1.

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
