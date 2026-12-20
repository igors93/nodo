#include "app/VerifyV1.hpp"

#include "crypto/Hex.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/V1ArtifactStream.hpp"
#include "node/V1NetworkAdmission.hpp"
#include "node/V1ValidationContext.hpp"
#include "node/history/StorageMigration.hpp"
#include "node/consensus/BlockProductionPhase.hpp"
#include "node/consensus/BlockVotingPhase.hpp"

#include <algorithm>
#include <charconv>
#include <fstream>
#include <stdexcept>

namespace nodo::app {
namespace {
using Chain = node::V1ValidationContext;
using Encoding = serialization::V1EncodingPrimitives;
using Kind = Encoding::Kind;

Chain::Digest pin(const std::string &hex) {
  Chain::Digest result{};
  if (!crypto::hasHexByteSize(hex, result.size())) {
    throw std::invalid_argument("Expected a 32-byte V1 network pin");
  }
  const auto bytes = crypto::hexDecode(hex);
  std::copy(bytes.begin(), bytes.end(), result.begin());
  return result;
}

Chain::Bytes readObject(const std::filesystem::path &path, Kind kind) {
  const auto length = std::filesystem::file_size(path);
  if (length < 8 || length > Encoding::maxObjectBytes(kind)) {
    throw std::invalid_argument("V1 object length outside bounds");
  }
  Chain::Bytes bytes(length);
  std::ifstream input(path, std::ios::binary);
  if (!input.read(reinterpret_cast<char *>(bytes.data()), length) ||
      input.peek() != std::char_traits<char>::eof() || input.bad()) {
    throw std::runtime_error("Failed to read V1 object");
  }
  return bytes;
}
} // namespace

CommandLineResult verifyV1(const std::vector<std::string> &args) {
  const bool migration = args.size() >= 7 &&
      (args[6] == "migrate" || args[6] == "verify-migration");
  if (args.size() < 7 || args.size() !=
      (args[6] == "reload" || migration ? 7U : args[6] == "peer" ? 12U : 8U)) {
    return CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED,
        "Expected verify-v1 CHAIN GENESIS_HASH RULES_HASH GENESIS_FILE DATA_DIR OP [INPUT_FILE]\n");
  }
  const auto &op = args[6];
  if (!migration && op != "reload" && op != "peer" && op != "produce" && op != "vote" &&
      op != "finalize" && op != "store" && op != "import" && op != "sync" && op != "snapshot") {
    return CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED, "Unknown V1 operation\n");
  }
  Chain chain(args[1], pin(args[2]), pin(args[3]), readObject(args[4], Kind::GENESIS));
  using Store = node::FinalizedBlockStore;
  Store::reload(chain, args[5], op == "verify-migration" ? Store::V1ReloadMode::VerifyMigration
                                                        : Store::V1ReloadMode::Recover);
  if (migration) {
    const auto result = op == "migrate" ? node::StorageMigration::migrate(chain)
                                        : node::StorageMigration::verify(chain);
    if (!result.success) {
      return CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED,
                                        "V1 storage migration failed " + result.reason + "\n");
    }
    return CommandLineResult::success(
        result.reason + " height=" + std::to_string(result.height) +
        " rules=" + result.sourceRules.toHex() + " next_rules=" + result.targetRules.toHex() +
        " input_root=" + result.inputRoot.toHex() + " output_root=" + result.outputRoot.toHex() +
        " supply=" + std::to_string(result.supplyRaw) + "\n");
  }
  bool ok = false;
  if (op == "reload") {
    ok = true;
  } else if (op == "peer") {
    std::int64_t now = 0;
    const auto *end = args[10].data() + args[10].size();
    const auto parsed = std::from_chars(args[10].data(), end, now);
    ok = parsed.ec == std::errc{} && parsed.ptr == end && now > 0 &&
         node::V1NetworkAdmission::replayCapture(
             chain, pin(args[7]), pin(args[8]), pin(args[9]), now,
             node::readV1Frames(args[11], 3));
  } else if (op == "produce") {
    ok = !consensus::BlockProductionPhase::produce(
              chain, readObject(args[7], Kind::PROPOSAL)).empty();
  } else if (op == "vote") {
    ok = consensus::BlockVotingPhase::validateForPrevote(
        chain, readObject(args[7], Kind::PROPOSAL));
  } else if (op == "finalize") {
    const auto frames = node::readV1Frames(args[7], 2);
    ok = frames.size() == 2 && node::RuntimeBlockPipeline::commitCertifiedBlock(
        chain, frames[0], frames[1]);
  } else if (op == "store") {
    ok = node::FinalizedBlockStore::persist(chain, readObject(args[7], Kind::FINALIZED_ARTIFACT));
  } else if (op == "import" || op == "sync") {
    // Local file batches are bounded independently of the smaller wire limits.
    if (std::filesystem::file_size(args[7]) > 64U * 1024U * 1024U) {
      throw std::invalid_argument("V1 batch exceeds 64 MiB");
    }
    const auto frames = node::readV1Frames(args[7], 4096);
    ok = op == "sync" ? chain.sync(frames) :
        node::PersistentBlockStateSyncApplier::importFinalizedBatch(chain, frames);
  } else if (op == "snapshot") {
    ok = node::PersistentBlockStateSyncApplier::verifySnapshot(
        chain, readObject(args[7], Kind::STATE_SNAPSHOT));
  }
  if (!ok) {
    return CommandLineResult::failure(CommandLineStatus::COMMAND_FAILED,
                                       "V1 verification failed " + chain.error() + "\n");
  }
  return CommandLineResult::success("V1 verification only height=" +
      std::to_string(chain.finalizedHeight()) + " state_root=" +
      Encoding::hex(chain.stateRoot()) + "\n");
}
} // namespace nodo::app
