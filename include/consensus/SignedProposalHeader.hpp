#ifndef NODO_CONSENSUS_SIGNED_PROPOSAL_HEADER_HPP
#define NODO_CONSENSUS_SIGNED_PROPOSAL_HEADER_HPP

#include "core/BlockHeader.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureBundle.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace nodo::consensus {

struct SignedProposalHeader {
  static constexpr std::size_t kHistoricalBytes = 445;
  static constexpr std::size_t kEncodedBytes = kHistoricalBytes + 3 * 8;

  core::BlockHeader header;
  crypto::Hash256 genesisId;
  std::string proposerAddress;
  std::uint64_t round = 0;
  std::int64_t proposedAt = 0;
  std::optional<std::uint64_t> validRound;
  crypto::Hash256 prevoteQcHash;
  crypto::SignatureBundle signature;
  // Only previously signed evidence can use the pre-meter padding.
  bool historicalPadding = false;

  bool hasValidSigningFields() const;
  bool isValid() const;
  std::string signingPayload() const;
  std::string encode() const;
  static SignedProposalHeader decode(std::string_view bytes);
  bool verify(const std::string &expectedProposer,
              const core::ValidatorRegistry &validators,
              const crypto::CryptoPolicy &policy,
              const crypto::SignatureProvider &provider) const;
};

} // namespace nodo::consensus

#endif
