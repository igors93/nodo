#ifndef NODO_CONSENSUS_BLOCK_PROPOSAL_PHASE_HPP
#define NODO_CONSENSUS_BLOCK_PROPOSAL_PHASE_HPP

#include "consensus/ProposalJustification.hpp"
#include "core/Block.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "p2p/GossipMesh.hpp"

#include <cstdint>
#include <string>
#include <utility>

namespace nodo::node {
class NodeRuntime;
class NodeDataDirectoryConfig;
}

namespace nodo::consensus {

struct BlockProposalResult {
  bool proposed() const { return m_proposed; }
  bool recoveryRequired() const { return m_recoveryRequired; }
  const std::string &reason() const { return m_reason; }
  const std::string &serializedProposal() const { return m_serializedProposal; }

  static BlockProposalResult ok(std::string serializedProposal = "") {
    BlockProposalResult r;
    r.m_proposed = true;
    r.m_serializedProposal = std::move(serializedProposal);
    return r;
  }

  static BlockProposalResult skipped(std::string reason) {
    BlockProposalResult r;
    r.m_proposed = false;
    r.m_reason = std::move(reason);
    return r;
  }

  static BlockProposalResult blocked(std::string reason) {
    auto result = skipped(std::move(reason));
    result.m_recoveryRequired = true;
    return result;
  }

private:
  bool m_proposed = false;
  bool m_recoveryRequired = false;
  std::string m_reason;
  std::string m_serializedProposal;
};

/*
 * BlockProposalPhase — Phase 2 of BFT consensus.
 *
 * Signs a validated candidate block as a formal proposal and broadcasts it
 * to peers via the gossip mesh so they can validate and cast their votes.
 *
 * This phase has no side effects on local chain state.
 */
class BlockProposalPhase {
public:
  /*
   * Sign the block as a proposal for (round, now) and broadcast via gossip.
   * Check the scheduled key, tip and any PREVOTE proof before requesting
   * a signature. The live runtime supplies the frozen validator set.
   *
   * Returns ok() on successful broadcast; skipped() with a reason otherwise.
   */
  static BlockProposalResult
  propose(const node::NodeRuntime &runtime, const core::Block &block,
          const std::string &proposerAddress,
          std::uint64_t round, std::int64_t proposedAt,
          const crypto::Signer &signer, p2p::GossipMesh &gossip,
          const crypto::SignatureProvider &provider,
          const ProposalJustification &justification =
              ProposalJustification::none(),
          const node::NodeDataDirectoryConfig *directory = nullptr);
};

} // namespace nodo::consensus

#endif
