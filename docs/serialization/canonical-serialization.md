# Canonical Serialization

This page describes the `nodo/0.13` runtime binary encoding
([ADR 0016](../spec/adr-0016-runtime-binary-profile.md)) alongside the target
v1 binary contract in [protocol v1](../spec/protocol-v1.md),
[ADR 0008](../spec/adr-0008-canonical-binary.md), and
[v1 vectors](../spec/vectors-v1.md).

Canonical serialization means the same logical object must always produce the
same byte sequence. Hashes, signatures, state roots, storage checks, and replay
validation depend on deterministic binary bytes.

## Core rule

```text
decode(encode(object)).encode() == encode(object)
```

If the round trip fails, trailing bytes remain, or any field is non-canonical,
the input must be rejected fail-closed.

A decoder must also treat every count in its input as untrusted: refuse a count
that the remaining input cannot hold before using it for a loop or an
allocation. `CanonicalReader::readCount` enforces this for all binary formats.
Decoding must not recurse, or repeat work, for each level of nesting an
attacker can choose. The [fuzz targets](../getting-started/testing.md#fuzzing)
check these rules for every decoder of untrusted input.

## Runtime binary profile (`nodo/0.13`, ADR 0016)

Every object the `nodo/0.13` runtime hashes, signs, transmits, or stores uses
the v1 binary primitives under runtime version `0`:

- **Prefix:** `4e4f444f 0000 KKKK` (`"NODO" || u16(0) || u16(kind)`),
  implemented in `serialization::ObjectCodec`.
- **Kinds:** `1..14` preserve their v1 top-level meanings (`GENESIS` through
  `NETWORK_ENVELOPE`); `256+` cover runtime-specific records (economic records,
  coin lots, slashing evidence, sync messages, archive proofs, checkpoints, and
  state domains).
- **Strict isolation from v1:** v1 decoders accept only version `1` and runtime
  decoders accept only version `0`; neither protocol can decode objects from
  the other.
- **No text fallback:** legacy `nodo/0.11` text object decoders (`Block{...}`,
  `Transaction{...}`, `ValidatorVoteRecord{...}`, `NetworkEnvelope{...}`, etc.)
  are removed. `nodo/0.11` peers, genesis documents, key files (`NODO_KEY_FILE_V3`),
  and data directories (storage schema versions 1 and 2) are rejected fail-closed
  with no in-place migration.

## Hash-derived identifiers and external text boundaries

Every block ID, parent link, transaction and record ID, Merkle node, protocol
root, evidence ID, receipt/event-log hash, economic/governance/staking record
ID, archive digest, and checkpoint digest is held, compared, ordered, and
encoded as 32 raw bytes (`crypto::Hash256`).

Hexadecimal is restricted strictly to external textual interfaces (JSON-RPC,
CLI, logs, file names, and key-value file wrappers):

- Textual hashes must be canonical lowercase 64-character hex (`toHex()` /
  `fromHex()` / `parseHex()`). Uppercase, truncated, padded, or placeholder
  spellings (`GENESIS`, `SNAPSHOT`) are rejected.
- Optional hashes use `std::optional<crypto::Hash256>` in memory and a single
  `0x00`/`0x01` presence flag in binary encoding.
- Account references inside binary objects encode valid Nodo addresses as
  `0x01 || 20-byte payload`, 32-byte object IDs as `0x02 || 32-byte hash`, and
  development labels as `0x00 || u32(len) || label`, refusing any label that
  spells an address or a 64-char hex ID.

## Domain-separated hashing and signing

All protocol commitments, identifiers, and signed digests use the ADR 0008
tagged hash rule via `crypto::taggedHash`:

```text
H(domain, bytes) = SHA-256("NODO/V1/" || domain || 0x00 || bytes)
```

- Block IDs hash the compact binary `BlockHeader` (`H("BLOCK", header.encode())`),
  which commits height, 32-byte parent ID (all-zero only at height 0),
  timestamp, record count, count-committed ordered record Merkle root, and
  optional state and receipt roots.
- Ordered Merkle trees (`MerkleKind::RECORD`, `RECEIPT`, `STATE_DOMAIN`) use
  `MERKLE-LEAF/`, `MERKLE-NODE/`, `MERKLE-EMPTY/`, and `MERKLE-ROOT/` domains
  over raw binary elements and 32-byte digests with RFC 6962 power-of-two
  splitting and no odd-leaf duplication.
- Compact sparse Merkle trees (`StateRootCalculator`, `SparseMerkleTree`) use
  `SMT-EMPTY`, `SMT-NODE`, `SMT-KEY`, `SMT-LEAF/account`, and
  `SMT-LEAF/validator` over raw binary encodings.
- Signatures cover `H("SIGN/...", canonical_binary_preimage)` with no unsigned
  metadata (`createdAt` is absent from `crypto::Signature`).

Independent runtime profile vectors are published in
[runtime-profile-vectors.json](../spec/runtime-profile-vectors.json) and
verified by `scripts/generate_runtime_profile_vectors.py --check` and
`tests/serialization/RuntimeProfileVectorTests.cpp`.

## Protocol version history

- **`nodo/0.6`–`nodo/0.7`:** compact block header split and PRECOMMIT time
  admission.
- **`nodo/0.8` (roadmap 2.2):** `crypto::Hash256` binary chain commitments,
  raw 32-byte Merkle children, and typed `BlockParent`.
- **`nodo/0.9` (roadmap 2.4):** ordered, count-committed Merkle trees without
  odd-leaf duplication.
- **`nodo/0.10` (roadmap 2.8):** BLS12-381 aggregate quorum certificates with
  PoP-verified keys and canonical signer bitmaps.
- **`nodo/0.11` (roadmap 2.6):** removal of unsigned `createdAt` from
  `crypto::Signature`, strict lowercase hex keys/signatures, and authenticated
  `voteReasonHash`.
- **`nodo/0.12` (roadmap 2.12):** full migration of runtime objects, hashing,
  and signing to the ADR 0016 canonical binary profile under version `0`,
  migration of all hash-derived identifiers to `crypto::Hash256`, storage
  schema v3, and `NODO_KEY_FILE_V4`.
- **`nodo/0.13` (roadmap 2.13):** proposal signatures over fixed-size headers
  and PREVOTE QC commitments, compact equivocation evidence, and storage schema v4.

## Normative v1 binary format

The target [v1 protocol](../spec/protocol-v1.md) and
[ADR 0008](../spec/adr-0008-canonical-binary.md) fix version `1`
(`4e4f444f 0001 KKKK`) for all 15 top-level consensus kinds.
[Object byte vectors](../spec/v1-object-vectors.json),
[conformance vectors](../spec/v1-conformance-vectors.json), and
`V1CanonicalCodec` anchor its framing, closed payload/action registry, state
domains, and network payloads with strict full-consumption decoding. The
`nodo/0.13` runtime shares the same binary primitives and hash/Merkle rules
under version `0` while keeping v1 objects strictly separated until the
remaining v1 activation gates complete.
