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

### Protocol identifiers and signed bytes

The [domain table](../../src/crypto/SigningDomain.cpp) maps a typed domain to
a binary tag, a hash domain and an immutable BLS suffix. The BLS DST is
`NODO_BLS12381G2_XMD:SHA-256_SSWU_RO_` followed by those exact suffix bytes.
The display name returned by `signingDomainToString` has no role in either
signing or verification. Changing a protocol identifier requires a versioned
compatibility decision even when the identifier happens to be printable.

| Development path | Inputs authenticated by the signer |
| --- | --- |
| [Transaction](../../src/core/Transaction.cpp) | Chain ID, numeric type, tagged source and destination, nonce, time, raw amount and fee, ordered lot hashes and authored data bytes. Changing the data changes the signature. |
| [Protection proposal](../../src/core/ValidatorBlockProposalSignature.cpp) | Tagged account, public key, height, block and parent hashes, prior chain size, expected parent, ordered record IDs and time. |
| [Peer HELLO](../../src/p2p/PeerHandshakeManager.cpp) | Peer IDs, endpoint host and numeric port, fingerprint, observation times, network, chain and protocol IDs, genesis hash, encoded status, raw challenge and ephemeral keys, and creation time. |
| [Archival registration and proof](../../src/archive/ArchiveSignature.cpp) | The purpose enum selects `ARCHIVE/REGISTRATION` or `ARCHIVE/PROOF` and must match the encoded object kind. Ed25519 signs the inner digest under `SIGN/ARCHIVE`. Proof bodies carry raw challenge and Merkle hashes. |

The [account codec](../../src/serialization/ObjectCodec.cpp) distinguishes
a development label, a 20-byte address and a 32-byte object reference by
tag. Such labels identify protocol objects and remain significant. CLI
descriptions of governance outcomes and localized status messages never
substitute for these fields. The [V1 verification profile](../protocol/v1-verification.md)
uses its own domain preimages and remains disabled for signing.

### Signing and replay coverage

The development rows cover the current wire profile. The schema 4 replay
reader verifies original bytes and selects historical vote, governance and
staking rules. Existing signatures are never regenerated during projection.

| Signed object | Producer and check | Persistence or use | Negative coverage |
| --- | --- | --- | --- |
| User transaction including governance, registration and rotation | [Builder](../../src/core/TransactionBuilder.cpp), [signer](../../src/crypto/Signer.cpp) and [admission](../../src/node/TransactionAdmissionValidator.cpp) | [Mempool](../../src/node/PersistentMempoolStore.cpp) and [replay](../../src/node/ProtocolStateTransition.cpp) | [Changed operands and translated labels](../../tests/node/GovernancePresentationTests.cpp), [signature checks](../../tests/crypto/SignatureMalleabilityTests.cpp) |
| Validator proof of possession | [BLS provider](../../src/crypto/Bls12381SignatureProvider.cpp) and [registry](../../src/core/ValidatorRegistry.cpp) | Genesis and validator state | [Wrong key and missing proof](../../tests/crypto/BlsProofOfPossessionTests.cpp) |
| Validator proposal, vote and external request | [Signer](../../src/crypto/Signer.cpp), [adapter](../../src/crypto/OutofProcessSigner.cpp), [header](../../src/consensus/SignedProposalHeader.cpp) and [vote](../../src/consensus/ValidatorVoteRecord.cpp) | Signer watermarks, [round recovery](../../src/consensus/ConsensusRoundManager.cpp) and [evidence](../../src/consensus/SlashingEvidence.cpp) | [Retries and restart](../../tests/crypto/OutofProcessSignerTests.cpp), [mutated targets](../../tests/node/SlashingEvidenceMessageTests.cpp) and [independent headers](../../tests/serialization/GovernanceProfileVectorTests.cpp) |
| PREVOTE and PRECOMMIT certificates | [Vote aggregation and verification](../../src/consensus/QuorumCertificate.cpp) | [Proposal justification](../../src/consensus/ProposalJustification.cpp) and [finality replay](../../src/node/FinalityArtifactValidator.cpp) | [Phase, reason and signer changes](../../tests/consensus/AggregateQuorumCertificateTests.cpp) |
| Protection proposal | [Creation and verification](../../src/core/ValidatorBlockProposalSignature.cpp) | Protection record commitment | [Field changes](../../tests/core/ValidatorBlockProposalSignatureTests.cpp) |
| Peer HELLO | [Handshake manager](../../src/p2p/PeerHandshakeManager.cpp) | Session authentication | [Handshake tests](../../tests/p2p/PeerHandshakeManagerTests.cpp) |
| Archival registration and proof | [Purpose and signature](../../src/archive/ArchiveSignature.cpp) | [Provider](../../src/archive/ArchiveProvider.cpp) and [proof validation](../../src/archive/ArchivalProof.cpp) | [Archival tests](../../tests/archive/ArchivalProofTests.cpp) |
| Protocol V1 transaction, vote and proposal | [Reference vectors](../spec/vectors-v1.md) and [block pipeline](../../src/node/V1BlockPipeline.cpp) | [Verified artifact stream](../../src/node/V1ArtifactStream.cpp) | [Independent inputs](../../scripts/test_v1_node.py) and [admission](../../tests/consensus/V1ProposalAdmissionTests.cpp) |
| Protocol V1 handshake, envelope and peer record | [Conformance vectors](../spec/v1-conformance-vectors.json) and [network admission](../../src/node/V1NetworkAdmission.cpp) | Verification only | [Network rejection tests](../../tests/node/V1NetworkAdmissionTests.cpp) |
| Successor protection enrollment, request, stop, seal, delivery, coverage, dispute, pause, handover and recovery (prefixes `0x5001` and `0x5002`) | [Codec](../../src/protection/ProtectionEvidenceCodec.cpp) and [admission gate](../../src/protection/ProtectionEvidenceGate.cpp), each role under its own [`PROT/SIGN/` domain](../spec/protection-evidence.md#kind-registry-and-domains) | Test-only gate snapshot. No node service, peer message or producer | [Independent vectors](../spec/protection-evidence-vectors.md), [decoder probe](../../fuzz/ProtectionProbe.cpp) and [restarts](../../tests/protection/ProtectionEvidencePersistenceTests.cpp) |
| Off-chain payment request and merchant acknowledgement (prefix `0x5201`) | [Codec](../../src/payment/PaymentDocumentCodec.cpp) under [`PAY/SIGN/REQUEST` and `PAY/SIGN/ACKNOWLEDGEMENT`](../spec/payment-requests.md#framing-and-identities) with a dedicated request key | Test-only [register, matcher and acknowledgement check](../../src/payment/PaymentVerifier.cpp). Never a spending authorization | [Independent vectors](../spec/payment-request-vectors.md), [decoder probe](../../fuzz/PaymentProbe.cpp) and [fuzz target](../../fuzz/PaymentDocumentFuzzer.cpp) |
| Successor genesis: operator owner signature and proof of possession, creator signature over the approved manifest (prefix `0x5101`) | [Codec](../../src/funding/FundingEvidenceCodec.cpp) under three [`FUND/SIGN/` domains](../spec/funding-evidence.md#signing-without-circular-hashes) | Test-only [genesis verifier](../../src/funding/FundingVerifier.cpp) with independent pins. No post-genesis record is signed | [Independent vectors](../spec/funding-evidence-vectors.md), [decoder probe](../../fuzz/FundingProbe.cpp) and [fuzz target](../../fuzz/FundingEvidenceFuzzer.cpp) |

Successor system records such as assignments, outcomes and credits carry
no individual signature. Their `PROT/SIGN/` names are reserved and refused
by the signer. The successor domains are absent from the V1 and
development registries. Domain registration alone does not enable a producer. Runtime governance
actions use the user transaction signature. Runtime certificates aggregate
individual vote signatures. Neither the old directory reader nor the V1
verification entry points grant authority to sign for those profiles.

### Validator signing requests and recovery

[Signer](../../src/crypto/Signer.cpp) and the
[external signer adapter](../../src/crypto/OutofProcessSigner.cpp) take an
unsigned proposal header or a typed vote. The proposal target is the ID of
the embedded block header. Its proposer must match the signing key. Votes
use an explicit PREVOTE or PRECOMMIT step and optional 32-byte block and
parent hashes. A nil vote omits both. The signing code derives the wire
reason identifier from the step and target presence. There is no caller
parameter for a rendered description, a separate target label or an
arbitrary preimage. The adapter rebuilds the signing bytes and returns a
signature bundle checked against the expected domain, key and payload.

The adapter stores local metadata with prefix
`NODO_OUT_OF_PROCESS_SIGNER_STATE_V2` followed by LF, an optional public
key fingerprint, and slots for proposal, PREVOTE and PRECOMMIT in that order.
Each slot stores a big-endian u64 height and round, an optional block ID and
an optional domain-separated signing digest. Optional hashes use one byte
0 or 1 and exactly 32 bytes when present. An empty slot has two zero
coordinates and no hashes. A final raw SHA-256 over all preceding bytes
detects accidental corruption. The state file requires trusted local storage.

On first use of a legacy V1 file the reader checks canonical decimal fields,
the old 32-bit round limit and lowercase hash spellings. It accepts `NONE`
only for an unused slot and `nil` only for an occupied vote slot.
An occupied legacy slot lacks an exact signing digest, so the adapter refuses
any retry at that height and round. The old vote slot fences both phases.
The first successful advance writes V2 atomically with the validator key
fingerprint and retains any other legacy fences. Never reset a failed or
ambiguous file to an empty state. Preserve it for investigation.

An exact retry at the latest signed coordinate reproduces the signature.
A changed timestamp, certificate, parent or other signed field at the same
step and coordinate fails. Neither vote phase may regress below the latest
vote coordinate.

### Shared signing guard

[SigningGuard](../../src/crypto/SigningGuard.cpp) holds these rules for every
signer of one key. The local `Signer`, the external adapter and the remote
signer of roadmap 8.1 all open it the same way. Every request takes an
exclusive OS lock on `<file>.lock` and re-reads the file. It checks the key,
the network, the step, height and round, the block ID and the
domain-separated digest of the exact payload. It then signs and writes the
new watermark atomically before returning the signature. Nothing comes
from memory, so threads, instances and processes that open one file never
release two different digests for one slot. An exact retry signs the same
digest again without rewriting the file. A request that arrives while
another signer holds the lock waits up to two seconds and is then refused.

A guard bound to a network writes `NODO_SIGNING_GUARD_V3` followed by LF,
the chain ID as a string, the genesis ID, the key fingerprint and the
three slots of V2, with the same final SHA-256. A proposal header names
its genesis, which must match. Votes carry no network field, so a guard
file is never shared between networks. An unbound guard, such as the
external adapter without a configured network, keeps writing V2 and
inherits the network of a V3 file. A V2 file gains the network on its
next bound write and keeps its fences.

Doubt fences the instance until it is reopened and signs nothing. That
covers a failed or uncertain write, an unreadable or altered file, a file
that disappears after it was seen, or another key or network. A missing
file starts empty, so never delete a guard or restore an older copy.

The daemon attaches `runtime/signing_guard.nodo` from its data directory
to its validator signer at start, unless `node run --signing-guard PATH`
names a shared file. Every process holding the key must use the same file:
a primary and a standby on one host, or the replicas of a future remote
signer. Separate files on separate hosts cannot fence each other. The
authenticated remote service, independent payload decoding and custody
remain in [roadmap item 8.1](../roadmap.md).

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
