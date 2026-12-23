#ifndef NODO_CONSENSUS_BLOCK_PROPOSAL_PHASE_HPP
#define NODO_CONSENSUS_BLOCK_PROPOSAL_PHASE_HPP

#include "consensus/ProposalJustification.hpp"
#include "consensus/ValidValue.hpp"
#include "core/Block.hpp"
#include "crypto/SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "p2p/GossipMesh.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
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
  // Peers that accepted the broadcast. Zero means only the local node has it.
  std::size_t peersReached() const { return m_peersReached; }

  static BlockProposalResult ok(std::string serializedProposal = "",
                                std::size_t peersReached = 0) {
    BlockProposalResult r;
    r.m_proposed = true;
    r.m_serializedProposal = std::move(serializedProposal);
    r.m_peersReached = peersReached;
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
  std::size_t m_peersReached = 0;
};

// The unsigned content of this node's proposal in one round. It is saved
// before signing, so a retry after a crash or a lost reply signs the same
// header and the signing guard accepts it as the same digest.
struct OwnProposal {
  std::uint64_t round = 0;
  std::string proposer;
  std::int64_t proposedAt = 0;
  crypto::Hash256 genesisId;
  ProposalJustification justification;
  core::Block block;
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
   * With a data directory the unsigned proposal is journaled first. A
   * proposal already journaled for this height, round and proposer is
   * signed again instead of the request. A journal that cannot be read or
   * written, or a refusal by the signer's guard, returns blocked().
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

  /*
   * The scheduled proposer's choice under ADR 0015. With a valid value from
   * an earlier round of this height, sign that same block again and attach
   * its PREVOTE certificate. Only without one call `produce` for a fresh
   * block. A durable lock on another block is left only for a certificate
   * strictly newer than the lock and older than `round`.
   */
  // `<consensus recovery path>.proposal`. One file holds the latest own
  // proposal. An entry for another height or round is ignored.
  static std::filesystem::path ownProposalPath(const node::NodeDataDirectoryConfig &directory);
  // Empty when there is none. Throws when it cannot be read exactly.
  static std::optional<OwnProposal> loadOwnProposal(const node::NodeDataDirectoryConfig &directory);

  static BlockProposalResult
  proposeRound(const node::NodeRuntime &runtime,
               const std::optional<ValidValue> &validValue,
               const std::function<std::optional<core::Block>()> &produce,
               const std::string &proposerAddress, std::uint64_t round,
               std::int64_t proposedAt, const crypto::Signer &signer,
               p2p::GossipMesh &gossip, const crypto::SignatureProvider &provider,
               const node::NodeDataDirectoryConfig *directory = nullptr);
};

} // namespace nodo::consensus

#endif
