# Canonical Serialization

This page describes the `nodo/0.11` development format. The future v1 binary
contract and its byte vectors are in [protocol v1](../spec/protocol-v1.md) and
[v1 vectors](../spec/vectors-v1.md).

Canonical serialization means the same logical object must always produce the same serialized representation.

This is required because hashes, signatures, state roots, storage checks, and replay validation depend on deterministic bytes or text.

## Core rule

```text
deserialize(serialize(object)).serialize() == serialize(object)
```

If the round trip fails, the input must be rejected.

A decoder must also treat every count in its input as untrusted: refuse a count
that the remaining input cannot hold before using it for a loop or an
allocation. `CanonicalReader::readCount` does this for binary formats.
Decoding must not recurse, or repeat work, for each level of nesting an
attacker can choose. The [fuzz targets](../getting-started/testing.md#fuzzing)
check these rules for every decoder of untrusted input.

## Text format rule

Current development serialization uses strict deterministic text for many protocol objects.

Example shape:

```text
ObjectName{fieldA=valueA;fieldB=valueB;fieldC=valueC}
```

Rules:

- object names are case-sensitive;
- field names are case-sensitive;
- fields appear in exact required order;
- semicolon separators are exact;
- no optional spaces;
- no trailing separator;
- no unknown fields;
- no duplicate fields;
- no missing required fields.

## Lists

```text
fieldName=[ObjectA{...},ObjectA{...}]
```

List order must be deterministic. If an object requires sorting, the sorting rule must be part of the specification.

## Numeric values

Numeric values should use canonical base-10 representation unless a specific field explicitly defines another encoding. No ambiguous leading zeros, signs, or whitespace should be accepted.

## Hash and signature safety

A signed object must serialize exactly the same way on every node. A hash commitment must be computed from canonical serialization only.

## Hash fields in text formats

Hashes are 32-byte values in memory (`crypto::Hash256`). In the development
text formats a hash field is exactly 64 lowercase hexadecimal digits; any other
spelling, including upper case, other lengths, placeholder labels and the
former `GENESIS`/`SNAPSHOT` markers, is rejected while decoding. An absent
optional root is an empty field, a nil vote's block is `nil`, and an archive
pruning manifest without a snapshot boundary writes `NONE`; these tokens are
the textual encoding of an explicitly typed absence, never a hash value.

Since `nodo/0.8` the block header's `previousHash` is the parent block ID, or
64 zero digits at height 0 (the v1 genesis rule). A zero parent above height 0
or a non-zero parent at height 0 is rejected. The local fast-sync snapshot
base has no textual parent and can never be decoded from text.

## Development block header and body

Since `nodo/0.6`, blocks use `Block{...;payload=BlockHeader{...};records=[...]}`. The
header contains height, parent hash, timestamp, record count, an ordered
record Merkle root, state root and receipt root. It contains no record payload.
The block ID is SHA-256 of the exact header text. Each ordered record leaf is
`hashLeaf("NODO_BLOCK_RECORD_0.6:" || decimal_index || ":" || decimal_byte_length || ":" || canonical_record)`;
the node hash uses raw 32-byte children and the RFC 6962 split applies. No
odd leaf is duplicated. The nonempty root hashes `NODO_MERKLE_ROOT:` followed
by the eight-byte big-endian leaf count and tree hash. The record count
is also committed in the header. Decoders reconstruct the block and require
both the recomputed header and full serialization to match byte for byte.
Older record-bearing block headers are rejected. This format is incompatible
with `nodo/0.5` persisted blocks and peers; there is no in-place migration.
`nodo/0.7` also changes PRECOMMIT time admission and rejects `nodo/0.6` peers.
`nodo/0.8` hashes Merkle nodes over raw 32-byte children instead of their hex
spelling and replaces the genesis parent sentinel, so every block ID and state
root differs from `nodo/0.7`; `nodo/0.7` peers, genesis documents and data
directories are rejected and there is no in-place migration.
The full v1 header and binary Merkle rules are specified in
[ADR 0005](../spec/adr-0005-compact-block-header.md).

`nodo/0.9` commits leaf order and count in block, receipt and protocol-state
roots. It rejects `nodo/0.8` peers and persisted data; there is no in-place
migration. The normative v1 binary Merkle domains and vectors remain separate.

`nodo/0.10` (roadmap 2.8) replaces `votes=[...]` in `QuorumCertificate` with
`signerBitmap`, `voteTimestamps` and a 96-byte BLS12-381 `aggregateSignature`
over V2 aggregatable vote payloads (`NODO_VALIDATOR_VOTE_PAYLOAD_V2`). Legacy
individual-vote QCs and `nodo/0.9` peers, genesis documents and data
directories are rejected with no in-place migration.

`nodo/0.11` (roadmap 2.6) eliminates signature malleability by removing the
unauthenticated `createdAt` field from `crypto::Signature` (now exact 5 fields:
`suite`, `domain`, `algorithm`, `publicKey`, `signatureHex`), requiring
canonical lowercase hex on all public keys and signatures, authenticating
`reasonHash` in V3 aggregatable vote payloads (`NODO_VALIDATOR_VOTE_PAYLOAD_V3`)
and `QuorumCertificate` (`voteReasonHash`), enforcing strict canonical
round-trip decoding on `SignedBlockProposalMessage`, and advancing archive
provider registration and archival proof binary schemas to V2 without unsigned
timestamps. Legacy `Signature{...;createdAt=...}` encodings, V1 archive
binaries, and `nodo/0.10` peers, genesis documents, and data directories are
rejected fail-closed with no in-place migration.

## V1 binary format

The target [v1 protocol](../spec/protocol-v1.md) and
[ADR 0008](../spec/adr-0008-canonical-binary.md) fix one versioned binary
format for every consensus kind. [Object byte vectors](../spec/v1-object-vectors.json)
and C++ tests anchor its framing, typed schemas, hash and Merkle rules.
`V1CanonicalCodec` implements every v1 top-level kind, closed payload/action
registry, state domain and network payload with strict full-consumption
decoding. The `nodo/0.11` development runtime remains a separate text-based
protocol; it is not interpreted as v1 and there is no compatibility fallback.
