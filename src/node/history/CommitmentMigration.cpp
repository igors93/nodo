#include "node/history/CommitmentMigration.hpp"

#include "MigrationJournal.hpp"
#include "config/ProtocolVersion.hpp"
#include "core/StateRootCalculator.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/StakeBacking.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/HistoryWriteLock.hpp"
#include "storage/PersistedTipState.hpp"
#include "utils/SafeScalar.hpp"

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string_view>

namespace nodo::node {
namespace {
namespace fs = std::filesystem;
using Root = core::StateRootCalculator;
using Image = storage::PersistedTipState;
using Directory = NodeDataDirectoryConfig;
using Result = StorageMigrationResult;

void require(bool condition, const char *reason) {
  if (!condition) throw std::runtime_error(reason);
}

void checkDirectory(const Directory &directory) {
  const auto &root = directory.rootPath();
  require(directory.isValid() && fs::is_directory(fs::symlink_status(root)),
          "Expected a detached projection workspace.");
  for (const auto &entry : fs::directory_iterator(root)) {
    const auto name = entry.path().filename();
    if (name == CommitmentMigration::sourceName || name == "history.write.lock") {
      require(fs::is_regular_file(entry.symlink_status()) && entry.hard_link_count() == 1,
              "The projection input and lock must be independent regular files.");
    } else {
      require(name == "migrations" && fs::is_directory(entry.symlink_status()),
              "A commitment projection requires a separate offline directory.");
    }
  }
}

std::string readImage(const fs::path &path, const CommitmentAnchor &anchor) {
  require(fs::is_regular_file(fs::symlink_status(path)) && fs::hard_link_count(path) == 1,
          "Missing or aliased commitment source image.");
  const auto size = fs::file_size(path);
  require(size && size <= Image::kMaxEncodedBytes, "Invalid commitment source size.");
  std::string bytes(static_cast<std::size_t>(size), '\0');
  std::ifstream input(path, std::ios::binary);
  require(input.read(bytes.data(), static_cast<std::streamsize>(size)) &&
              input.peek() == std::char_traits<char>::eof() && !input.bad() &&
              crypto::sha256(bytes) == anchor.imageHash,
          "The source image differs from its independently pinned bytes.");
  return bytes;
}

// The immutable first generation is the row source. The second generation
// only needs the new commitments, including the auxiliary tree directory.
std::string projectionBytes(const StorageMigrationPlan &plan, const CommitmentAnchor &anchor,
                            const crypto::Hash256 &accounts, const CommitmentProjection &view) {
  serialization::CanonicalWriter writer;
  writer.writeString("NODO_COMMITMENT_PROJECTION_V1");
  writer.writeHash(anchor.imageHash);
  writer.writeHash(plan.inputRoot);
  writer.writeHash(plan.outputRoot);
  writer.writeHash(accounts);
  writer.writeUInt64(plan.supplyRaw);
  writer.writeUInt32(static_cast<std::uint32_t>(view.summaries.size()));
  for (const auto &[name, value] : view.summaries) {
    writer.writeString(name);
    writer.writeString(value);
  }
  writer.writeUInt32(static_cast<std::uint32_t>(view.trees.size()));
  for (const auto &[name, tree] : view.trees) {
    writer.writeString(name);
    writer.writeString(tree.summary(name));
  }
  require(writer.size() <= 8192, "Unexpectedly large commitment projection.");
  return writer.byteString();
}

StorageMigrationPlan project(const fs::path &path, const CommitmentAnchor &anchor,
                             CommitmentProjection &view) {
  StorageMigrationPlan plan;
  plan.inputState = readImage(path, anchor);
  const auto image = Image::decode(plan.inputState);
  require(image.trees.empty() && image.protocolDomains.size() == 8 &&
              image.genesisConfigId == anchor.genesis && image.height == anchor.height &&
              image.blockHash == anchor.block && image.stateRoot == anchor.stateRoot &&
              image.encode() == plan.inputState,
          "Expected a canonical finalized 0.17 state at the pinned block.");

  core::AccountStateView accounts;
  for (const auto &account : image.accounts)
    require(accounts.putAccount(account), "Invalid account in commitment source.");
  // The historical root uses the source bytes verbatim, before decoding or
  // projecting any domain into a different representation.
  require(accounts.stateRoot() == image.accountRoot &&
              Root::calculateProtocolStateRoot(accounts, image.protocolDomains) == anchor.stateRoot,
          "The 0.17 accounts or protocol bytes disagree with finality.");
  auto state = ProtocolDomainCodec::decodeState(image.protocolDomains);
  require(state.lots.genesisId() == anchor.genesis && state.lots.chainId() == anchor.chainId,
          "The monetary history belongs to a different chain.");
  StakeBacking::verify(accounts, state, image.height);

  view.summaries = encodeChangedDomains(state).values();
  view.trees = executionTrees(state);
  require(view.trees.emplace("accounts", accounts.storageTree()).second,
          "Duplicate account tree.");
  const auto output = Root::calculateProtocolStateRoot(accounts, view.summaries);
  require(output && !output->isZero() && *output != anchor.stateRoot,
          "Missing or unchanged projected state commitment.");

  // Exercise the same row decoder used after restart. Comparing the complete
  // old representation catches any omitted history even if balances agree.
  const auto restoredAccounts = core::AccountStateView::fromTree(view.trees.at("accounts"));
  const auto restored = restoreExecutionTrees(restoredAccounts, view.trees, view.summaries);
  StakeBacking::verify(restoredAccounts, restored, image.height);
  require(restoredAccounts.stateRoot() == image.accountRoot && restored.supply == state.supply &&
              ProtocolDomainCodec::encodeState(restored) == image.protocolDomains &&
              Root::calculateProtocolStateRoot(restoredAccounts, view.summaries) == output,
          "Commitment projection changed historical bytes, accounts or supply.");

  // Logical commitment profile versions, independent of the directory schema.
  plan.fromVersion = 17;
  plan.toVersion = 18;
  plan.height = anchor.height;
  plan.chainId = anchor.chainId;
  plan.genesis = anchor.genesis;
  plan.tip = anchor.block;
  plan.certificate = anchor.certificateHash;
  plan.inputRoot = anchor.stateRoot;
  plan.outputRoot = *output;
  plan.supplyRaw = state.supply.rawUnits();
  plan.historyHash = crypto::taggedHash("STORAGE-FINALIZED-IMAGE",
      {anchor.imageHash.toBytes(), plan.tip.toBytes(), plan.certificate.toBytes()});
  plan.sourceCodec = "nodo/0.17/monetary-lots";
  plan.targetCodec = "nodo/0.18/domain-trees/projection";
  plan.sourceRules = crypto::taggedHash("STORAGE-DEVELOPMENT-RULES",
      {plan.genesis.toBytes(), plan.sourceCodec, "eight-raw-domains-v1"});
  plan.targetRules = crypto::taggedHash("STORAGE-DEVELOPMENT-RULES",
      {plan.genesis.toBytes(), plan.targetCodec, "authenticated-domain-trees-v1"});
  plan.migrationHash = crypto::taggedHash("STORAGE-DEVELOPMENT-MIGRATION",
      {plan.sourceRules.toBytes(), plan.targetRules.toBytes(), "project-keyed-domains-v1"});
  plan.outputState = projectionBytes(plan, anchor, image.accountRoot, view);
  return plan;
}

CommitmentProjection run(const Directory &directory, const CommitmentAnchor &anchor,
                         migration::Mode mode) {
  require(anchor.sourceProtocol == "nodo/0.17" &&
              std::string_view(config::kProtocolVersion) == "nodo/0.18" &&
              utils::isSafeIdentifier(anchor.chainId, 240) && anchor.height &&
              !anchor.genesis.isZero() && !anchor.block.isZero() && !anchor.stateRoot.isZero() &&
              !anchor.certificateHash.isZero() && !anchor.imageHash.isZero(),
          "Expected a complete, independently finalized 0.17 anchor.");
  const auto &root = directory.rootPath();
  checkDirectory(directory);
  const bool verify = mode == migration::Mode::Verify;
  const auto source = root / CommitmentMigration::sourceName;
  const auto archive = root / "migrations" / "1.state";
  if (verify)
    require(fs::is_regular_file(fs::symlink_status(root / "history.write.lock")),
            "No installed commitment projection.");
  const storage::HistoryWriteLock lock(root);
  checkDirectory(directory);
  CommitmentProjection view;
  const auto plan = project(verify ? archive : source, anchor, view);
  const auto unchanged = [&] {
    checkDirectory(directory);
    if (!verify || fs::exists(fs::symlink_status(source)))
      require(readImage(source, anchor) == plan.inputState, "Projection source changed.");
    if (verify)
      require(readImage(archive, anchor) == plan.inputState, "Projection archive changed.");
  };
  view.result = migration::install(root, plan, false, mode, unchanged);
  unchanged();
  return view;
}

Result checked(const Directory &directory, const CommitmentAnchor &anchor, migration::Mode mode) {
  try {
    return run(directory, anchor, mode).result;
  } catch (const std::exception &error) {
    Result rejected;
    rejected.reason = error.what();
    return rejected;
  }
}
} // namespace

Result CommitmentMigration::install(const Directory &directory, const CommitmentAnchor &anchor) {
  return checked(directory, anchor, migration::Mode::Install);
}

Result CommitmentMigration::verify(const Directory &directory, const CommitmentAnchor &anchor) {
  return checked(directory, anchor, migration::Mode::Verify);
}

CommitmentProjection CommitmentMigration::rebuild(const Directory &directory,
                                                   const CommitmentAnchor &anchor) {
  return run(directory, anchor, migration::Mode::Verify);
}

} // namespace nodo::node
