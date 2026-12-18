#ifndef NODO_CONSENSUS_PROPOSAL_JUSTIFICATION_HPP
#define NODO_CONSENSUS_PROPOSAL_JUSTIFICATION_HPP

#include "consensus/QuorumCertificate.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace nodo::consensus {

enum class ProposalJustificationType { NONE, UNLOCK_QUORUM_CERTIFICATE };

std::string proposalJustificationTypeToString(ProposalJustificationType type);

/*
 * ProposalJustification is the typed "Proof-Of-Lock" a proposer attaches to
 * a block proposal when nominating a block different from what quorum may
 * already be locked on from an earlier round.
 *
 * A validator locked on a conflicting block can vote for the candidate only
 * with a valid PREVOTE QC for that candidate from a round at least as recent
 * as its lock and earlier than the current proposal round.
 */
class ProposalJustification {
public:
  ProposalJustification();

  static ProposalJustification none();
  static ProposalJustification
  unlockQuorumCertificate(QuorumCertificate certificate);

  ProposalJustificationType type() const;
  bool hasUnlockCertificate() const;
  // Throws std::logic_error if hasUnlockCertificate() is false.
  const QuorumCertificate &unlockCertificate() const;

  bool isValid() const;
  std::string encode() const;
  static ProposalJustification decode(std::string_view bytes);

  /*
   * The BFT unlock safety rule itself, extracted from ConsensusEventLoop so
   * it is independently testable: is it safe for a validator locked at
   * lockedRound to vote for candidateBlockHash instead, in round `round`,
   * given this justification? validators must be the validator set active
   * at the candidate's height; policy/provider drive the certificate's
   * cryptographic verification. Never throws; a malformed or absent
   * justification simply yields false.
   */
  static bool permitsUnlock(const ProposalJustification &justification,
                            std::uint64_t lockedRound,
                            const crypto::Hash256 &candidateBlockHash,
                            std::uint64_t round,
                            const core::ValidatorRegistry &validators,
                            const crypto::CryptoPolicy &policy,
                            const crypto::SignatureProvider &provider,
                            std::string *reason = nullptr);

private:
  ProposalJustificationType m_type;
  QuorumCertificate m_certificate;
};

} // namespace nodo::consensus

#endif
