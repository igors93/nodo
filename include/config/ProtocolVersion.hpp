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
inline constexpr const char *kProtocolVersion = "nodo/0.9";

} // namespace nodo::config

#endif
