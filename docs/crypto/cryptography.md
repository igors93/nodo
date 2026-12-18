# Cryptography

Nodo uses cryptographic providers through explicit boundaries so algorithms and policies can evolve without hidden protocol shortcuts.

## Current foundations

The project includes foundations for:

- address derivation;
- Ed25519 user/peer signatures through OpenSSL;
- BLS12-381 validator signatures through BLST;
- signature-provider interfaces;
- audited signature-provider boundary;
- hash-provider boundary;
- crypto policy and suite identifiers;
- post-quantum provider interface placeholders.

## Hash values

Since development protocol `nodo/0.8` (roadmap 2.2), every block ID, parent
link, transaction and ledger-record ID, Merkle and sparse-Merkle node, state,
receipt and record root, validator-set root and consensus, storage or sync
reference to them is a `crypto::Hash256`: the 32 raw bytes of a SHA-256
digest.

- `crypto::sha256` and `crypto::sha256Concat` are the only digest entry points
  for these values. They call the C `nodo_hash_digest_parts` boundary, which
  returns a status, and throw if hashing fails; no empty or placeholder digest
  is ever produced.
- Hash values are compared, ordered and combined as bytes. Merkle nodes hash
  `prefix || left[32] || right[32]`, and binary preimages (state domains,
  finalized-state commitments, sync, snapshot and checkpoint codecs) embed the
  raw 32 bytes.
- Hexadecimal is only a textual rendering for external interfaces: the
  development text formats, files, peer messages, JSON-RPC, CLI and logs. It
  is produced with `toHex()` and parsed with `fromHex()`/`parseHex()`, which
  accept exactly 64 lowercase hex digits, so each hash has one spelling.
- Absence is explicit: optional commitments use `std::optional<Hash256>`, nil
  votes carry no block ID, and the block parent is a typed `core::BlockParent`
  (genesis, parent block or local snapshot base) instead of the former
  `"GENESIS"` and `"SNAPSHOT"` strings. Genesis commits the all-zero parent ID,
  as in protocol v1 ([ADR 0005](../spec/adr-0005-compact-block-header.md)).

Textual identifiers of economic, governance, evidence and archive records
(for example evidence IDs, coin-lot IDs and ADR 0014 archive digests) are still
hex text inside their own record formats; roadmap 2.12 tracks their migration.

## Address derivation

Addresses should be derived deterministically from public key material and network/policy context. Address validation should reject malformed, unknown, or unsafe formats.

## Signature policy

Every signed protocol object should bind the correct context. A signature should not be valid across unrelated domains if replay would be unsafe.

Since development protocol `nodo/0.11` (roadmap 2.6), `crypto::Signature` carries no unauthenticated metadata (`createdAt` is removed from `Signature`, `SignatureBundle`, and `ArchiveSignature`). Required timestamps and heights are authenticated inside the signed message payloads themselves (such as `Transaction.timestamp`, `ValidatorVoteRecord.createdAt`, `QuorumCertificate.voteTimestamps`, `SignedBlockProposalMessage.proposedAt`, `PeerHelloMessage.createdAt`, and archive heights). All public keys and signatures require canonical lowercase hex, Ed25519 verification rejects non-canonical high-S signatures, and legacy `Signature{...;createdAt=...}` encodings fail closed on deserialization.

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
proofs. Genesis documents require a proof for each bootstrap validator;
`keys create --type validator` prints one for the genesis ceremony.
Aggregation requires a verified proof for every distinct signer key. The
breaking development formats are validator payload V2, genesis document V2
and protocol-domain codec V3; old formats fail closed.

### BLS aggregate quorum certificates

Since development protocol `nodo/0.10` (roadmap 2.8), `QuorumCertificate`
replaces individual vote records with a single 96-byte compressed BLS12-381 G2
aggregate signature, a canonical LSB-first signer bitmap indexing
`ValidatorRegistry::eligibleValidatorAddresses()`, and the ordered per-signer
vote timestamps authenticated by that signature. Every validator registration
caches an immutable `VerifiedBlsPublicKey` PoP witness at construction; QC
aggregation and verification accept only PoP-verified keys, reject duplicate
signers, reject non-canonical or non-zero-padded bitmaps, and use a single
pairing check when signers share a timestamp (or grouped multi-pairing across
distinct timestamps). Individual `ValidatorVoteRecord` objects and
`DoubleVoteEvidence` remain individually signed for gossip and slashing
accountability.

The normative protocol V1 codec remains separate: it specifies 32-byte
Ed25519 consensus keys and no BLS fallback. These development BLS proofs and
aggregate QCs do not change its canonical objects or vectors.

## Secret key material in memory

Since roadmap 2.9, secrets never live in `std::string`. `crypto::SecureBuffer`
(`include/crypto/SecureMemory.hpp`) is a non-copyable, movable byte buffer
whose allocator wipes every block it releases with `OPENSSL_cleanse`: on
destruction, on growth, on a shrinking resize and on `wipe()`. A `memset`
before `free` can be removed by the compiler as a dead store; `OPENSSL_cleanse`
cannot.

- `PrivateKey` holds raw key bytes in a `SecureBuffer` and cannot be copied.
  `KeyPair` copies share one immutable `PrivateKey`, so a key exists once in
  memory and is wiped when the last copy is destroyed.
- The Ed25519 and BLS providers sign straight from those bytes. A
  `blst_scalar` on the stack is wiped by a `ScopedWipe` guard on every exit,
  including exceptions, and seed-derived keys are hashed directly into secure
  memory.
- `KeyEncryptionService` derives the AES key into secure memory and decrypts
  into secure memory. AES-GCM writes plaintext before it checks the tag, so a
  failed decryption also wipes that unauthenticated output. Passwords and
  plaintext are borrowed as `std::string_view`, never copied.
- `KeyStore` reads, builds, writes and compares key files inside secure
  buffers. Its parser returns views into the buffer, and file I/O is
  unbuffered, so no stream buffer keeps a copy.
- `OutofProcessSigner` keeps its decrypted validator key in a `PrivateKey`.
  The CLI reads passwords directly into secure memory.
- Peer sessions keep X25519 ephemeral keys, the ECDH and HKDF outputs and the
  per-session AES key in secure memory, and do not retain the shared secret
  after deriving the session key.

These changes are internal: key files, encrypted envelopes, derived keys,
session ids and encrypted frames are byte-for-byte unchanged.
## Key-file encryption (Argon2id)

Since roadmap 2.10, `KeyEncryptionService` encrypts all new password-protected
key files exclusively with **Argon2id v1.3 (RFC 9106)** and **AES-256-GCM**
under the versioned `NODO_ENC_V2` envelope format:

```text
NODO_ENC_V2:argon2id;v=19;m=65536;t=3;p=1:<lower_hex(salt[32] || nonce[12] || tag[16] || ciphertext)>
```

- **Default parameters:** `v=19` (`0x13`), `m=65536` KiB (64 MiB), `t=3`
  iterations, `p=1` lane, 32-byte CSPRNG salt, 12-byte CSPRNG GCM nonce, and
  32-byte derived AES key held in `SecureBuffer`.
- **Authenticated header & key binding:** AES-256-GCM AAD commits to both the
  exact versioned KDF header and `keyId`, preventing parameter-downgrade
  tampering and cross-key swapping.
- **Resource & security bounds:** headers are strictly parsed and validated
  before allocating KDF memory (`m` in `[19456, 262144]` KiB, `t` in `[2, 16]`,
  `p` in `[1, 8]`, `v == 19`, canonical decimal integers, lowercase hex,
  envelope `<= 16384` bytes), defeating both downgrade attacks and OOM/CPU DoS
  from maliciously crafted key files.
- **Legacy migration:** legacy `NODO_ENC_V1` (PBKDF2-HMAC-SHA256) key files
  remain readable for compatibility and are never created for new keys.
  Operators can upgrade legacy or lower-parameter encrypted keys in place via
  `KeyStore::migrateKeyEncryption` or `nodo keys migrate --key-id <id>`, which
  decrypts into secure memory, verifies round-trip key equality before writing,
  and replaces the file atomically.

## Post-quantum boundary

Post-quantum interfaces are architectural boundaries, not a claim that post-quantum production signatures are active. Any future post-quantum provider must be specified, audited, and compatibility-tested before activation.

## Production warning

Cryptographic primitives and key custody must be externally reviewed before mainnet activation.
