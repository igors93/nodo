#ifndef NODO_CONFIG_PROTOCOL_VERSION_HPP
#define NODO_CONFIG_PROTOCOL_VERSION_HPP

namespace nodo::config {

// Wire compatibility is independent of the software release in VERSION.
//
// nodo/0.8 (roadmap 2.2): hashes are 32-byte values, Merkle and sparse-Merkle
// nodes hash raw child digests, binary preimages embed raw hashes, and the
// genesis parent is the all-zero ID instead of the "GENESIS" sentinel. Every
// block ID, state root and persisted artifact therefore differs from
// nodo/0.7; nodes refuse nodo/0.7 peers, genesis documents and data
// directories rather than reinterpreting them. There is no in-place
// migration.
// nodo/0.9 (roadmap 2.4): ordered, count-committed Merkle roots replace
// sorted leaves and duplicated odd nodes. Block, receipt and state roots,
// and therefore block IDs, are incompatible with nodo/0.8.
// nodo/0.10 (roadmap 2.8): quorum certificates replace individual vote lists
// with a BLS12-381 aggregate signature over PoP-verified keys and a canonical
// signer bitmap, using V2 aggregatable vote signing payloads. Peers, genesis
// documents and data directories from nodo/0.9 are rejected.
// nodo/0.11 (roadmap 2.6): removes the unauthenticated createdAt field from
// crypto::Signature, enforces canonical lowercase hex on all public keys and
// signatures, authenticates vote reasonHash in V3 aggregatable vote payloads
// and QuorumCertificate, and upgrades archive provider/proof binary schemas
// to V2 without unsigned timestamps. Legacy Signature{...;createdAt=...}
// encodings and nodo/0.10 peers, genesis documents, and data directories are
// rejected fail-closed.
// nodo/0.12 (roadmap 2.12): every hashed, signed, sent and stored protocol
// object uses the v1 binary rules under runtime version 0 (ADR 0016), and
// every hash-derived identifier is a 32-byte value. Addresses, transaction
// IDs, block IDs, votes, certificates, evidence, genesis IDs and state roots
// all differ from nodo/0.11. Text encodings have no decoder any more, so
// nodo/0.11 peers, genesis documents, key files and data directories are
// rejected; there is no in-place migration.
// nodo/0.13 (roadmap 2.13): fixed-size signed proposal headers and PREVOTE
// proof-of-lock certificates replace the previous proposal and evidence bytes.
// nodo/0.14 starts new development histories with typed governance and
// staking records. Only the explicit historical reader can select 0.13.
inline constexpr const char *kHistoricalProtocolVersion = "nodo/0.13";
// nodo/0.15 binds measured work and congestion price into each block,
// meters receipts and burns the entire offered fee from the first height.
// nodo/0.16 binds exact locked bootstrap lots to genesis and accounts for
// them in supply and stake. Reopening an earlier directory under these rules
// would change the genesis ID and every subsequent state commitment.
// nodo/0.17 makes the monetary lot ledger mandatory. State roots, transfer
// receipts and funded governance deposits cannot be inferred from a 0.16
// balance snapshot. Preserve the original chain with its matching binary.
// 0.18 commits keyed domain trees. V1 and pinned historical readers
// keep their own commitments. The header version may not be relabeled.
inline constexpr const char *kProtocolVersion = "nodo/0.18";

} // namespace nodo::config

#endif
