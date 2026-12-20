#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "node/FastSyncSnapshot.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/history/CheckpointBootstrap.hpp"
#include "node/history/FinalizedStateCheckpoint.hpp"
#include "node/history/FullProtocolStateSnapshot.hpp"

#include <string>

namespace {

using namespace nodo;

constexpr std::uint64_t kMaxSnapshotBytes = 4U << 20U;

// The protocol domains a snapshot carries, one codec per domain.
template <typename Codec>
void checkDomain(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Codec::decode(text); },
      [](const auto &value) { return Codec::encode(value); });
}

void checkDomains(const fuzz::Selected &outer) {
  const auto input = fuzz::select(outer.data, outer.size, 7);
  if (!input.has_value()) {
    return;
  }
  const std::string text = input->text();
  switch (input->selector) {
  case 0:
    checkDomain<node::SupplyDomainCodec>("SupplyDomainCodec::decode", text);
    break;
  case 1:
    checkDomain<node::BurnsDomainCodec>("BurnsDomainCodec::decode", text);
    break;
  case 2:
    checkDomain<node::StakingDomainCodec>("StakingDomainCodec::decode", text);
    break;
  case 3:
    checkDomain<node::GovernanceDomainCodec>("GovernanceDomainCodec::decode",
                                             text);
    break;
  case 4:
    checkDomain<node::ValidatorsDomainCodec>("ValidatorsDomainCodec::decode",
                                             text);
    break;
  case 5:
    checkDomain<node::SlashingDomainCodec>("SlashingDomainCodec::decode",
                                           text);
    break;
  default:
    checkDomain<node::CoinLotsDomainCodec>("CoinLotsDomainCodec::decode", text);
    break;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 11);
  if (!input.has_value()) {
    return 0;
  }
  const auto encode = [](const auto &value) { return value.encode(); };

  switch (input->selector) {
  case 0: {
    const std::string text = input->text();
    const auto snapshot = fuzz::canonical(
        "FastSyncSnapshot::decode", text,
        [&] { return node::FastSyncSnapshot::decode(text); }, encode);
    if (snapshot.has_value()) {
      fuzz::require(fuzz::decode("FastSyncSnapshot::verifiesProtocolStateRoot",
                                 [&] {
                                   return snapshot->verifiesProtocolStateRoot();
                                 })
                        .has_value(),
                    "FastSyncSnapshot::verifiesProtocolStateRoot",
                    "verification must fail closed without throwing");
    }
    break;
  }
  case 1: {
    const fuzz::Bytes bytes = input->bytes();
    (void)fuzz::canonical(
        "FullProtocolStateSnapshot::decode", bytes,
        [&] {
          return node::FullProtocolStateSnapshot::decode(bytes,
                                                         kMaxSnapshotBytes);
        },
        encode);
    break;
  }
  case 2:
    fuzz::checkV1TopLevel(input->bytes(), fuzz::V1::Kind::STATE_SNAPSHOT);
    break;
  case 3: {
    const fuzz::Bytes bytes = input->bytes();
    const auto leafValue = fuzz::canonical(
        "V1CanonicalCodec::decodeStateLeaf", bytes,
        [&] { return fuzz::V1::decodeStateLeaf(bytes); },
        [](const auto &leaf) { return fuzz::V1::encodeStateLeaf(leaf); });
    if (leafValue && fuzz::observer) {
      fuzz::observed(("V1 domain " + std::to_string(leafValue->domain)).c_str());
    }
    break;
  }
  case 4: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "PersistentSnapshotSyncManifest::deserialize", text,
        [&] { return node::PersistentSnapshotSyncManifest::deserialize(text); },
        [](const auto &value) { return value.serialize(); });
    break;
  }
  case 5: {
    const fuzz::Bytes bytes = input->bytes();
    using Codec = node::PersistentBlockStateSyncCodec;
    (void)fuzz::canonical(
        "PersistentBlockStateSyncCodec::decodeSnapshotManifest", bytes,
        [&] { return Codec::decodeSnapshotManifest(bytes); },
        [](const auto &value) { return Codec::encodeSnapshotManifest(value); });
    break;
  }
  case 6:
    checkDomains(*input);
    break;
  case 7: {
    const fuzz::Bytes bytes = input->bytes();
    (void)fuzz::canonical(
        "FinalizedStateCheckpoint::decode", bytes,
        [&] { return node::FinalizedStateCheckpoint::decode(bytes); }, encode);
    break;
  }
  case 9: {
    const auto text = input->text();
    (void)fuzz::canonical("EpochCheckpoint::decode", text,
        [&] { return node::EpochCheckpoint::decode(text); }, encode);
    break;
  }
  case 10: {
    const auto text = input->text();
    (void)fuzz::canonical("ArchiveFrontier::decode", text,
        [&] { return node::ArchiveFrontier::decode(text); }, encode);
    break;
  }
  default: {
    const std::string text = input->text();
    const auto anchor =
        fuzz::decode("TrustedCheckpointAnchor::parse", [&] {
          return node::TrustedCheckpointAnchor::parse(text);
        });
    fuzz::require(anchor.has_value(), "TrustedCheckpointAnchor::parse",
                  "malformed input must return nullopt, not throw");
    fuzz::require(!anchor->has_value() || (*anchor)->serialize() == text,
                  "TrustedCheckpointAnchor::parse",
                  "accepted input is not canonical");
    break;
  }
  }
  return 0;
}
