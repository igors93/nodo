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

## Post-quantum boundary

Post-quantum interfaces are architectural boundaries, not a claim that post-quantum production signatures are active. Any future post-quantum provider must be specified, audited, and compatibility-tested before activation.

## Production warning

Cryptographic primitives and key custody must be externally reviewed before mainnet activation.
