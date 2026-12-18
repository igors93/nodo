# ADR 0016: Runtime binary profile and binary hash identifiers

**Status.** The development network introduced this profile at
`nodo/0.12` and extended it at `nodo/0.13`. [Roadmap 2.12 and 2.13](../roadmap.md)
remain open for text in committed values and proposal verification.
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
   address or canonical digest is rejected. Some formatted text still
   enters committed state, including execution details in
   [GovernanceExecutor](../../src/node/GovernanceExecutor.cpp). A display
   change there can affect the state root.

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
the signed header. These checks bind the bytes. The live path does not
verify the authority of every attached QC. See [proposal and lock
checks](../protocol/consensus.md#proposals-and-locks).

Kind 269 evidence contains two complete kind 318 objects in ascending block ID
order, followed by an eight-byte detection time excluded from the evidence ID.
The resulting 906-byte proof is independent of both block sizes. Gossip,
sync, persistent evidence files and ledger records may add their own
framing. Eligibility for a slash and tombstone also depends on the genesis
ID, historical validator set, proposer schedule, signatures, offense age
and prior application.

Wire version `nodo/0.13` and storage schema version 4 identify these changed
bytes. Nodes reject proposals and evidence written under the prior
signature schema.

## Verification

- Independent standard-library Python vectors live in
  [runtime-profile-vectors.json](runtime-profile-vectors.json) and are checked
  by `scripts/generate_runtime_profile_vectors.py --check` and
  [RuntimeProfileVectorTests](../../tests/serialization/RuntimeProfileVectorTests.cpp).
  Synthetic BLS bytes exercise framing. A valid proposer signature
  requires the corresponding key and cryptographic checks.
- Normative Protocol V1 vectors ([v1-object-vectors.json](v1-object-vectors.json),
  [v1-conformance-vectors.json](v1-conformance-vectors.json)) remain intact and
  isolated from the runtime profile, verified by `scripts/verify_v1_vectors.py`
  and `nodo_v1_probe`.
