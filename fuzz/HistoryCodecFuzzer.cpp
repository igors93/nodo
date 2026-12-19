#include "FuzzSupport.hpp"

#include "archive/ArchivalChallenge.hpp"
#include "archive/ArchivalProof.hpp"
#include "archive/ArchiveProvider.hpp"
#include "archive/ArchiveSegment.hpp"
#include "node/history/HistorySyncMessages.hpp"

namespace {

constexpr std::size_t kMaxProofBytes = nodo::node::HistorySyncLimits::kMaxArchivalProofBytes;

} // namespace

// Bounded-history and archival objects (ADR 0014). Checkpoints and state
// snapshots belong to the snapshot target.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  using namespace nodo;
  const auto input = fuzz::select(data, size, 5);
  if (!input.has_value()) {
    return 0;
  }
  const fuzz::Bytes bytes = input->bytes();
  const auto encode = [](const auto &value) { return value.encode(); };

  switch (input->selector) {
  case 0:
    (void)fuzz::canonical(
        "HistorySyncCodec::decode", bytes,
        [&] { return node::HistorySyncCodec::decode(bytes); },
        [](const auto &value) { return node::HistorySyncCodec::encode(value); });
    break;
  case 1:
    (void)fuzz::canonical(
        "ArchiveSegmentCommitment::decode", bytes,
        [&] { return archive::ArchiveSegmentCommitment::decode(bytes); },
        encode);
    break;
  case 2:
    (void)fuzz::canonical(
        "ArchivalChallenge::decode", bytes,
        [&] { return archive::ArchivalChallenge::decode(bytes); }, encode);
    break;
  case 3:
    (void)fuzz::canonical(
        "ArchivalProof::decode", bytes,
        [&] { return archive::ArchivalProof::decode(bytes, kMaxProofBytes); },
        encode);
    break;
  default:
    (void)fuzz::canonical(
        "ArchiveProviderRegistration::decode", bytes,
        [&] { return archive::ArchiveProviderRegistration::decode(bytes); },
        encode);
    break;
  }
  return 0;
}
