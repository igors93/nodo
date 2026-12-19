#include "FuzzSupport.hpp"
#include "LocalFixtures.hpp"
#include "../tests/common/V1AuthenticatedPeer.hpp"

#include "consensus/V1GenesisState.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/V1ArtifactStream.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"

#include <algorithm>
#include <sstream>

namespace {
using namespace nodo;
using Codec = node::V1ValidationContext::Codec;
using Import = node::PersistentBlockStateSyncApplier;

bool replay(test::v1::Receiver &receiver, const fuzz::Selected &input) {
  auto &chain = receiver.chain;
  auto bytes = input.bytes();
  switch (input.selector) {
  case 1: {
    const bool vote = consensus::BlockVotingPhase::validateForPrevote(chain, bytes);
    fuzz::observed("BlockVotingPhase::validateForPrevote", vote);
    const auto header = fuzz::decode("BlockProductionPhase::produce", [&] {
      const auto value = consensus::BlockProductionPhase::produce(chain, bytes);
      if (value.empty()) {
        return false;
      }
      fuzz::require(value == Codec::encodeHeader(Codec::decodeProposal(bytes).header),
                    "BlockProductionPhase::produce", "rebuilt header changed");
      return true;
    });
    fuzz::require(vote == header.value_or(false), "V1 proposal", "admission disagrees");
    return vote;
  }
  case 2:
    return chain.sync({bytes});
  case 4: {
    const bool ok = Import::verifySnapshot(chain, bytes);
    fuzz::observed("PersistentBlockStateSyncApplier::verifySnapshot", ok);
    if (!ok) {
      return false;
    }
    serialization::V1SnapshotReader reader(*chain.finalizedHeader(1));
    return reader.add(Codec::decodeStateSnapshot(bytes));
  }
  case 5:
    return chain.verifyEvidence(Codec::decodeEvidence(bytes));
  case 6:
    return chain.verifyTransaction(Codec::decodeTransaction(bytes));
  case 8:
    receiver.authenticate();
    return receiver.wire.admit(bytes, test::v1::now);
  default:
    break;
  }

  Codec::Digest pin{};
  if (input.selector == 7) {
    // The pin is a separate input, never inferred from the candidate transcript.
    if (bytes.size() < pin.size()) {
      return false;
    }
    std::copy_n(bytes.begin(), pin.size(), pin.begin());
    bytes.erase(bytes.begin(), bytes.begin() + pin.size());
  }
  std::istringstream stream(std::string(bytes.begin(), bytes.end()));
  const auto frames = fuzz::decode("readV1Frames", [&] {
    return node::readV1Frames(stream, input.selector == 3 ? 4096 : input.selector == 7 ? 3 : 2);
  });
  if (!frames) {
    return false;
  }
  if (input.selector == 3) {
    return Import::importFinalizedBatch(chain, *frames);
  }
  if (input.selector == 7) {
    return node::V1NetworkAdmission::replayCapture(
        chain, Codec::deriveEd25519PublicKey(test::v1::localSeed),
        Codec::deriveEd25519PublicKey(test::v1::remoteSeed), pin, test::v1::now, *frames);
  }
  return frames->size() == 2 &&
         node::RuntimeBlockPipeline::commitCertifiedBlock(chain, frames->front(), frames->back());
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  static constexpr const char *paths[] = {
      "V1GenesisState::derive", "V1ValidationContext::verifyProposal",
      "V1ValidationContext::sync", "PersistentBlockStateSyncApplier::importFinalizedBatch",
      "V1SnapshotReader::add", "V1ValidationContext::verifyEvidence",
      "V1ValidationContext::verifyTransaction", "V1NetworkAdmission::replayCapture",
      "V1NetworkAdmission::admit", "RuntimeBlockPipeline::commitCertifiedBlock",
      "FinalizedBlockStore::reload"};
  const auto input = fuzz::select(data, size, std::size(paths));
  if (!input) {
    return 0;
  }
  const auto route = input->selector;
  if (!route) {
    const auto raw = input->bytes();
    const auto genesis = fuzz::canonical("V1CanonicalCodec::decodeGenesis", raw,
        [&] { return Codec::decodeGenesis(raw); }, Codec::encodeGenesis);
    if (genesis) {
      (void)fuzz::decode(paths[0], [&] { return consensus::V1GenesisState::derive(*genesis); });
    }
    return 0;
  }

  static const test::VectorFile fixtures(test::readSpecFile("v1-node-vectors.json"));
  static const auto first = fixtures.section("blocks", 3).front().bytes("artifact_hex");
  std::optional<fuzz::LocalFiles> files;
  test::v1::Receiver receiver(fixtures.section("genesis", 1).front());
  auto &chain = receiver.chain;
  if (route >= 9) {
    const auto directory = files.emplace().directory.rootPath() / "v1";
    if (route == 10) {
      std::filesystem::create_directory(directory);
      fuzz::LocalFiles::replace(directory / "history.v1", input->text());
      const auto initial = chain.stateRoot();
      if (!fuzz::decode(paths[route], [&] {
            node::FinalizedBlockStore::reload(chain, directory);
            return true;
          })) {
        fuzz::require(chain.nextHeight() == 1 && chain.stateRoot() == initial,
                      paths[route], "failed reload installed a prefix");
      }
      return 0;
    }
    node::FinalizedBlockStore::reload(chain, directory);
  }
  if (route != 3 && route != 7 && route != 8) {
    fuzz::require(chain.sync({first}), "V1 corpus", "cannot authenticate first block");
  }
  const auto root = chain.stateRoot();
  const auto height = chain.nextHeight();
  const bool accepted = fuzz::decode(paths[route], [&] {
    return replay(receiver, *input);
  }).value_or(false);
  if (accepted && route == 9) {
    fuzz::require(chain.nextHeight() == height + 1, paths[route],
                  "a certified block must advance height exactly once");
  }
  if (!accepted || route == 1 || (route >= 4 && route <= 6)) {
    fuzz::require(height == chain.nextHeight() && root == chain.stateRoot(),
                  paths[route], "read-only or rejected input changed history");
  }
  return 0;
}
