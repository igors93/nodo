#ifndef NODO_CONSENSUS_V1_GENESIS_STATE_HPP
#define NODO_CONSENSUS_V1_GENESIS_STATE_HPP

#include "serialization/V1CanonicalCodec.hpp"

#include <vector>

namespace nodo::consensus {

class V1GenesisState {
public:
  // The caller pins the network and kind-1 hash. No balances, weights or
  // state commitments from a peer or database are inputs to this derivation.
  static std::vector<serialization::V1CanonicalCodec::StateLeaf>
  derive(const serialization::V1CanonicalCodec::Genesis &genesis);

  // Also required whenever an account or consensus key is bound after genesis.
  static bool validKey(const serialization::V1CanonicalCodec::PublicKeyBytes &key);
};

} // namespace nodo::consensus

#endif
