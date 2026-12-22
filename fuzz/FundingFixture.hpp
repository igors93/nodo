#ifndef NODO_FUZZ_FUNDING_FIXTURE_HPP
#define NODO_FUZZ_FUNDING_FIXTURE_HPP

// Inputs of the funding evidence fuzzer and its seeds. A genesis input is
// creator_control(32) || genesis, verified under pins taken from the genesis
// itself, so the fuzzer reaches the signature, binding, review and alias
// checks. A books input is creator_control(32) || u32(length) || genesis ||
// record, admitted after that genesis with five-second headers.

#include "funding/FundingVerifier.hpp"

#include <limits>
#include <optional>
#include <span>

namespace nodo::fuzz::funding {

using nodo::funding::Bytes;
using nodo::funding::Bytes32;
using Codec = nodo::funding::FundingEvidenceCodec;

inline nodo::funding::GenesisPins selfPins(std::span<const std::uint8_t> genesis,
                                           const Bytes32 &control) {
  nodo::funding::GenesisPins pins;
  pins.creatorControl = control;
  try {
    const auto decoded = Codec::decode(genesis);
    if (decoded.kind() != nodo::funding::Kind::GENESIS) {
      return pins;
    }
    const auto &m = std::get<nodo::funding::Genesis>(decoded.record).manifest;
    pins.chainId = m.pre.chainId;
    pins.genesisTime = m.pre.genesisTime;
    pins.ruleHash = m.pre.ruleHash;
    pins.manifestDigest = Codec::manifestDigest(genesis.subspan(12, genesis.size() - 76));
    pins.creatorKey = m.terms.creatorKey;
    for (const auto &op : m.operators) {
      pins.review.emplace_back(op.ownerKey, op.control);
    }
  } catch (const nodo::funding::CodecError &) {
  }
  return pins;
}

class Headers final : public nodo::funding::HeaderView {
public:
  explicit Headers(std::int64_t origin) : m_origin(origin) {}
  std::optional<std::int64_t> time(std::uint64_t height) const override {
    if (height > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max() - m_origin) /
                     5) {
      return std::nullopt;
    }
    return m_origin + 5 * static_cast<std::int64_t>(height);
  }
  std::optional<nodo::funding::EpochWeight> epoch(std::uint64_t) const override {
    return std::nullopt;
  }

private:
  std::int64_t m_origin;
};

struct BooksInput {
  Bytes32 control;
  std::span<const std::uint8_t> genesis;
  std::span<const std::uint8_t> record;
};

inline std::optional<BooksInput> split(std::span<const std::uint8_t> input) {
  if (input.size() < 36) {
    return std::nullopt;
  }
  const std::size_t length = (std::size_t{input[32]} << 24) | (std::size_t{input[33]} << 16) |
                             (std::size_t{input[34]} << 8) | std::size_t{input[35]};
  if (length > input.size() - 36) {
    return std::nullopt;
  }
  return BooksInput{*Bytes32::fromBytes(input.first(32)), input.subspan(36, length),
                    input.subspan(36 + length)};
}

inline Bytes join(const Bytes32 &control, const Bytes &genesis, const Bytes &record) {
  Bytes out(control.bytes().begin(), control.bytes().end());
  for (int shift = 24; shift >= 0; shift -= 8) {
    out.push_back(static_cast<std::uint8_t>(genesis.size() >> shift));
  }
  out.insert(out.end(), genesis.begin(), genesis.end());
  out.insert(out.end(), record.begin(), record.end());
  return out;
}

} // namespace nodo::fuzz::funding

#endif
