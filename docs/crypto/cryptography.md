# Cryptography

Nodo uses cryptographic providers through explicit boundaries so algorithms and policies can evolve without hidden protocol shortcuts.

## Current foundations

The project uses OpenSSL for Ed25519 user and peer signatures and blst for
BLS12-381 validator signatures. `ProtocolCryptoContext` selects the
providers and policy for a network. The audited-provider interface is
a separate integration boundary.

## Hash values

The [runtime profile](../spec/adr-0016-runtime-binary-profile.md) uses
`crypto::Hash256` for 32-byte digests, including block, transaction, record,
evidence and archive identifiers. [Hash256.cpp](../../src/crypto/Hash256.cpp)
implements `taggedHash(domain, bytes)` as SHA-256 over `"NODO/V1/"`,
the ASCII domain, one zero byte and the input bytes. This common domain
prefix does not activate V1. Runtime `ObjectCodec` objects encode version
0 and V1 objects encode version 1. The underlying checked SHA-256 helpers
throw on failure.

Ordered Merkle trees hash indexed leaves and raw child digests under
separate domains. A nonempty tree commits a big-endian `u32` count and
the tree hash. See [MerkleTree.cpp](../../src/core/MerkleTree.cpp) and
[the separate account and validator trees](../architecture/incremental-state-commitment.md).

Binary hash fields use raw bytes. `Hash256::toHex`, `fromHex` and
`parseHex` use exactly 64 lowercase hex digits at text boundaries such
as JSON-RPC, CLI, filenames and key-value fields. Some committed state
still contains formatted execution details, as tracked by [roadmap
2.12](../roadmap.md). The typed genesis parent uses an all-zero ID.
Optional commitments and nil votes use explicit absence.

## Address derivation

[AddressDerivation](../../src/crypto/AddressDerivation.cpp) takes the first
20 bytes of `taggedHash("ACCOUNT", publicKey.encode())`. The encoded key
includes an algorithm tag and length-prefixed key material.
[Address](../../src/crypto/Address.cpp) renders `nodo1`, 40 lowercase
hex digits for the payload and eight for the first four bytes of
`taggedHash("ADDRESS-CHECKSUM", "nodo1" || raw_payload)`. The same key
has the same address across network profiles. Chain selection and
network checks are separate.

## Signature policy

`CryptoPolicy` requires Ed25519 for user transactions and peer
authentication, and BLS12-381 for validator operations. Signature bundles
identify keys, domains and signatures. The authenticated message carries
the relevant timestamp or height. Key and signature text uses canonical
lowercase hex. The binary codecs write the key and signature bytes.

Transaction signing includes the chain ID. Proposal signing commits to the
block header, genesis, proposer, proposal round and timestamp, valid-round
presence and value, and the PREVOTE QC hash. The runtime's aggregate vote
payload binds height, optional block and parent hashes, round, decision,
reason and timestamp. It has no explicit chain or genesis field. See
[consensus verification limits](../protocol/consensus.md).

### BLS validator proof of possession

The development BLS12-381 validator path requires a 96-byte G2 proof of
possession (192 lowercase hex characters) for each compressed 48-byte G1
public key. The proof signs the **raw canonical compressed public-key bytes**
with the dedicated DST
`NODO_BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_V1`. This DST is separate from
every transaction, vote, proposal and certificate signing domain. The verifier
checks both points, their subgroup membership, non-infinity and the pairing.
Proofs are deterministic, key-bound and have no timestamp.

Registration and key rotation payloads carry the proof in their canonical
bytes, which the owner's transaction signature commits to. Admission, state
execution, validator registry and snapshot restore reject missing or invalid
proofs. Genesis documents require a proof for each bootstrap validator.
`keys create --type validator` prints one for the genesis ceremony.
Aggregation requires a verified proof for every distinct signer key.
The wire and data-directory identifiers come from the
[version sources](../protocol/protocol-overview.md#which-version-runs).

### BLS aggregate quorum certificates

The development runtime uses separate PRECOMMIT finality and PREVOTE
justification certificates. Both use a single 96-byte compressed BLS12-381 G2
aggregate signature, a canonical LSB-first signer bitmap indexing
`ValidatorRegistry::eligibleValidatorAddresses()`, and the ordered per-signer
vote timestamps authenticated by that signature. Every validator registration
caches an immutable `VerifiedBlsPublicKey` PoP witness at construction. QC
aggregation and verification accept only PoP-verified keys, reject duplicate
signers, reject non-canonical or non-zero-padded bitmaps, and use a single
pairing check when signers share a timestamp (or grouped multi-pairing across
distinct timestamps). Gossip and double-vote evidence carry individual signed votes.
The full certificate still scales with validator and signer count.

The separate normative protocol V1 codec specifies 32-byte
Ed25519 consensus keys and no BLS fallback. These development BLS proofs and
aggregate QCs do not change its canonical objects or vectors.

## Build provenance

The node links the [verified static libraries](../development/dependencies.md#native-inputs).
The development BLS provider uses the headers from the same BLST archive
as the C and assembly objects. The supported builds check OpenSSL header
and library versions and availability of the Argon2id provider at configure
time. Compare protocol vectors and both key types on each platform.

## Secret key material in memory

`crypto::SecureBuffer`
(`include/crypto/SecureMemory.hpp`) is a non-copyable, movable byte buffer
that wipes released allocations with `OPENSSL_cleanse`. It also clears
discarded bytes on a shrinking resize and on `wipe()`.

- `PrivateKey` holds raw key bytes in a `SecureBuffer` and cannot be copied.
  Copies of `KeyPair` share one immutable `PrivateKey`, which is wiped
  when the last reference is destroyed.
- The Ed25519 and BLS providers sign straight from those bytes. A
  `blst_scalar` on the stack is wiped by a `ScopedWipe` guard on every exit,
  including exceptions, and seed-derived keys are hashed directly into secure
  memory.
- `KeyEncryptionService` derives the AES key into secure memory and decrypts
  into secure memory. AES-GCM writes plaintext before it checks the tag, so a
  failed decryption also wipes that unauthenticated output. Passwords and
  plaintext are passed through `std::string_view`.
- `KeyStore` reads, builds, writes and compares key files inside secure
  buffers. Its parser returns views into the buffer, and file I/O is
  unbuffered, so no stream buffer keeps a copy.
- `OutofProcessSigner` keeps its decrypted validator key in a `PrivateKey`.
  The CLI reads passwords directly into secure memory.
- Peer sessions keep X25519 ephemeral keys, the ECDH and HKDF outputs and the
  per-session AES key in secure memory, and do not retain the shared secret
  after deriving the session key.

These protections cover the owned buffers. Environment variables, input
sources and operating-system copies are outside their lifetime guarantees.

## Key-file encryption (Argon2id)

`KeyEncryptionService` encrypts new password-protected
key files exclusively with **Argon2id v1.3 (RFC 9106)** and **AES-256-GCM**
under the versioned `NODO_ENC_V2` envelope format.

```text
NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:<lower_hex(salt[32] || nonce[12] || tag[16] || ciphertext)>
```

- **Default parameters** include `v=19` (`0x13`), `m=65536` KiB (64 MiB), `t=3`
  iterations, `p=1` lane, 32-byte CSPRNG salt, 12-byte CSPRNG GCM nonce, and
  32-byte derived AES key held in `SecureBuffer`.
- **Authenticated header and key binding.** AES-256-GCM AAD commits to both the
  exact versioned KDF header and `keyId`, preventing parameter-downgrade
  tampering and cross-key swapping.
- **Resource bounds.** Headers are strictly parsed and validated
  before allocating KDF memory (`m` in `[19456, 262144]` KiB, `t` in `[2, 16]`,
  `p` in `[1, 8]`, `v == 19`, canonical decimal integers, lowercase hex,
  envelope `<= 16384` bytes). These caps bound one derivation.
- **Envelope migration.** A current `NODO_KEY_FILE_V4` wrapper can contain
  a legacy `NODO_ENC_V1` PBKDF2 envelope. `KeyStore::migrateKeyEncryption`
  verifies the decrypted key before replacing the file. It rejects an
  obsolete outer key-file format or a plaintext key. See [key management](../security/key-management.md).

## Post-quantum boundary

The [signature bundle](../../include/crypto/SignatureBundle.hpp) can
hold multiple signatures. Its comments describe potential hybrid use.
The current providers implement Ed25519 and BLS12-381. No post-quantum
signature provider is active.

## Production warning

Cryptographic primitives and key custody must be externally reviewed before mainnet activation.
