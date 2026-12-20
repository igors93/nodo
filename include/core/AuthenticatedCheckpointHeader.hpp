#ifndef NODO_CORE_AUTHENTICATED_CHECKPOINT_HEADER_HPP
#define NODO_CORE_AUTHENTICATED_CHECKPOINT_HEADER_HPP

#include "core/BlockHeader.hpp"

#include <memory>

namespace nodo::consensus {
class QuorumCertificate;
}
namespace nodo::node {
class AuthenticatedReplayBase;
}

namespace nodo::core {

// A verified parent, never a block body. Only the local checkpoint verifier
// can bind a canonical header to its pinned state and finality evidence.
// Copies retain the same immutable proof across cache eviction and staging.
class AuthenticatedCheckpointHeader final {
public:
  AuthenticatedCheckpointHeader(const AuthenticatedCheckpointHeader &) = default;
  AuthenticatedCheckpointHeader &operator=(const AuthenticatedCheckpointHeader &) = default;

  const BlockHeader &blockHeader() const;
  std::uint64_t height() const { return blockHeader().height; }
  const crypto::Hash256 &hash() const;
  const crypto::Hash256 &previousHash() const { return blockHeader().parentId; }
  std::int64_t timestamp() const { return blockHeader().timestamp; }
  const crypto::Hash256 &stateRoot() const { return blockHeader().stateRoot.value(); }
  const crypto::Hash256 &checkpointId() const;
  const crypto::Hash256 &genesisConfigId() const;
  const consensus::QuorumCertificate &quorumCertificate() const;
  std::shared_ptr<const node::AuthenticatedReplayBase> replayBase() const {
    return m_base;
  }

private:
  friend class node::AuthenticatedReplayBase;
  explicit AuthenticatedCheckpointHeader(
      const std::shared_ptr<const node::AuthenticatedReplayBase> &base)
      : m_base(base) {}
  std::shared_ptr<const node::AuthenticatedReplayBase> m_base;
};

} // namespace nodo::core

#endif
