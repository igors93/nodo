#ifndef NODO_CONSENSUS_EVIDENCE_POOL_PERSISTENCE_HPP
#define NODO_CONSENSUS_EVIDENCE_POOL_PERSISTENCE_HPP

#include "crypto/Hash256.hpp"
#include "consensus/SlashingEvidence.hpp"

#include <string>

namespace nodo::consensus {

class EvidencePoolPersistence {
public:
  virtual ~EvidencePoolPersistence() = default;

  virtual void persist(const DoubleVoteEvidence &evidence) = 0;

  virtual void persist(const ProposerEquivocationEvidence &evidence) = 0;

  virtual bool erase(const crypto::Hash256& evidenceId) = 0;
};

} // namespace nodo::consensus

#endif
