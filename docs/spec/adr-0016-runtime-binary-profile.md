# ADR 0016: Runtime binary profile and binary hash identifiers for `nodo/0.12`

**Status:** implemented in `nodo/0.12` (roadmap 2.12).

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

`nodo/0.12` retires every textual hashing and signing preimage in the runtime
and moves all hashed, signed, transmitted, and persisted protocol objects onto
the canonical binary rules of [ADR 0008](adr-0008-canonical-binary.md) under
**runtime profile version `0`**:

1. **Versioned binary prefix and strict v1 isolation.**
   Every runtime object starts with the 8-byte prefix `4e4f444f 0000 KKKK`
   (`"NODO" || u16(0) || u16(kind)`), defined in `serialization::ObjectCodec`.
   Kinds `1..14` preserve their v1 meaning (`GENESIS` through `NETWORK_ENVELOPE`);
   kinds `256+` cover runtime-specific records (economic records, coin lots,
   slashing evidence, sync messages, archive proofs, and checkpoints). Because
   v1 decoders accept only version `1` and runtime decoders accept only version
   `0`, neither protocol can parse an object of the other.

2. **All hash-derived identifiers are `crypto::Hash256`.**
   Every hash-derived identifier and digest across consensus, core, economics,
   governance, staking, slashing evidence, receipts, event logs, network
   envelopes, protocol-domain commitments (`validator_weights`, `coin_lots`),
   data-availability challenges, archives, and checkpoints is held, compared,
   ordered, and hashed as 32 raw bytes (`crypto::Hash256`). Canonical lowercase
   hexadecimal rendering (`toHex()` / `fromHex()` / `parseHex()`) is restricted
   strictly to external textual interfaces (JSON-RPC, CLI, logs, file names,
   and key-value configuration/artifact wrappers).

3. **Canonical binary hashing and signing with zero text fallback.**
   Every object ID, address derivation (`H("ACCOUNT", public_key)`), checksum
   (`H("ADDRESS-CHECKSUM", "nodo1" || payload)`), Merkle root (`MERKLE-LEAF/`,
   `MERKLE-NODE/`, `MERKLE-EMPTY/`, `MERKLE-ROOT/`), SMT node (`SMT-EMPTY`,
   `SMT-NODE`, `SMT-KEY`, `SMT-LEAF/`), and signing digest (`H("SIGN/...",
   preimage)`) uses `crypto::taggedHash` over canonical binary bytes.
   Account references inside binary objects encode valid Nodo addresses as
   `0x01 || 20-byte payload`, 32-byte object IDs as `0x02 || 32-byte hash`, and
   development labels as `0x00 || u32(len) || label` while refusing any label
   that spells an address or a 64-char hex ID. Legacy text decoders are removed
   with no compatibility fallback.

4. **Protocol, storage, and key-file separation.**
   Because addresses, transaction IDs, block headers and IDs, votes, QCs,
   evidence, state roots, and genesis IDs all change relative to `nodo/0.11`,
   the runtime advances to:
   - protocol version `nodo/0.12` (`config::kProtocolVersion`);
   - storage schema version `3` (`StorageSchemaVersion`), rejecting schema
     versions `1` and `2` fail-closed with no in-place migration;
   - key file format `NODO_KEY_FILE_V4` (`KeyStore`), rejecting `NODO_KEY_FILE_V3`
     files whose stored address used the legacy pre-ADR-0016 derivation.

## Verification

- Independent standard-library Python vectors live in
  [runtime-profile-vectors.json](runtime-profile-vectors.json) and are checked
  by `scripts/generate_runtime_profile_vectors.py --check` and
  `tests/serialization/RuntimeProfileVectorTests.cpp`.
- Normative Protocol V1 vectors ([v1-object-vectors.json](v1-object-vectors.json),
  [v1-conformance-vectors.json](v1-conformance-vectors.json)) remain intact and
  isolated from the runtime profile, verified by `scripts/verify_v1_vectors.py`
  and `nodo_v1_probe`.
