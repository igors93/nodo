#include "node/CommittedEpochReports.hpp"

#include "node/AuthenticatedReplayBase.hpp"
#include "node/EpochMonetaryReportStore.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/FinalizedTreasuryAudit.hpp"
#include "node/FinalizedTreasurySectionValidator.hpp"
#include "node/MonetaryFirewall.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "storage/AtomicFile.hpp"

#include <filesystem>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

// The two existing epoch-zero files summarize the entire retained range.
// The independent chain auditor always rebuilds them from finalized evidence.
// This cursor only avoids rescanning the prefix on ordinary appends.
struct Prefix {
  economics::EpochMonetaryReport monetary;
  std::optional<economics::EpochTreasuryReport> treasury;
};

std::filesystem::path cursorPath(const NodeDataDirectoryConfig &directory) {
  return directory.epochMonetaryReportPath().parent_path() / "epoch_reports.cursor";
}

std::string readReport(const std::filesystem::path &path) {
  if (!std::filesystem::is_regular_file(std::filesystem::symlink_status(path)) ||
      std::filesystem::file_size(path) > 4096) {
    throw std::runtime_error("Missing or oversized epoch report file.");
  }
  return storage::AtomicFile::readTextFile(path);
}

// A retry may find a projection left by an interrupted rename. Reissue
// its barrier before a new cursor can make the pair visible.
void publishProjection(const std::filesystem::path &path, const std::string &bytes) {
  const auto status = std::filesystem::symlink_status(path);
  if (std::filesystem::exists(status)) {
    if (!std::filesystem::is_regular_file(status))
      throw std::runtime_error("Unsafe epoch projection path.");
    if (std::filesystem::file_size(path) == bytes.size() && readReport(path) == bytes) {
      storage::AtomicFile::syncParent(path);
      return;
    }
  }
  storage::AtomicFile::writeTextFile(path, bytes);
  if (readReport(path) != bytes)
    throw std::runtime_error("Epoch projection failed durable readback.");
}

std::string cursor(const NodeRuntimeManifest &manifest, const crypto::Hash256 &tip,
                   const std::string &monetary, const std::string &treasury,
                   std::size_t executed) {
  serialization::CanonicalWriter data;
  data.writeHash(manifest.genesisConfigId());
  data.writeHash(manifest.checkpointId());
  data.writeHash(manifest.checkpointProofHash());
  data.writeHash(tip);
  data.writeString(monetary);
  const auto prefix = crypto::sha256(data.bytes());
  data.writeString(treasury);
  data.writeUInt64(executed);
  return prefix.toHex() + crypto::sha256(data.bytes()).toHex();
}

std::optional<Prefix> loadPrefix(const NodeDataDirectoryConfig &directory,
                                 const NodeRuntime &runtime,
                                 const NodeRuntimeManifest &manifest,
                                 const economics::MonetaryPolicy &policy) {
  try {
    const auto saved = readReport(cursorPath(directory));
    const auto cash = readReport(directory.epochMonetaryReportPath());
    const auto treasury = readReport(directory.epochTreasuryReportPath());
    const auto money = EpochMonetaryReportStore::decode(cash, policy);
    const auto &supply = runtime.supplyState();
    if (!money.isValid() || money.epoch() != 0 ||
        money.startBlock() != supply.baseHeight() + 1 ||
        money.endBlock() < money.startBlock() ||
        money.endBlock() > manifest.latestBlockHeight() ||
        money.deltaCount() != money.endBlock() - supply.baseHeight() ||
        money.startingSupply() != supply.initialSupply() ||
        EpochMonetaryReportStore::encode(money) != cash) {
      return std::nullopt;
    }
    const auto hash = runtime.blockchain().hashAtHeight(money.endBlock());
    const auto last = supply.deltaAtHeight(money.endBlock());
    if (!hash || !last || last->blockHash() != *hash ||
        last->supplyAfter() != money.endingSupply()) {
      return std::nullopt;
    }
    const auto expected = cursor(manifest, *hash, cash, treasury,
                                 runtime.governanceExecutor().executedProposalCount());
    if (saved.size() != expected.size() || saved.compare(0, 64, expected, 0, 64)) {
      return std::nullopt;
    }
    Prefix prefix{money, std::nullopt};
    // Executed proposals are terminal and never removed. A new execution
    // can change the sorted spend digest, including in the middle of a batch.
    if (saved == expected) {
      auto report = EpochTreasuryReportStore::decode(treasury);
      if (report.epoch() == 0 && EpochTreasuryReportStore::encode(report) == treasury) {
        prefix.treasury = std::move(report);
      }
    }
    return prefix;
  } catch (const std::exception &) {
    // A missing or torn projection is entirely reproducible from the tip.
    return std::nullopt;
  }
}

economics::EpochMonetaryReport monetaryReport(
    const NodeRuntime &runtime, const economics::MonetaryPolicy &policy,
    const std::optional<Prefix> &prefix) {
  const auto &supply = runtime.supplyState();
  const auto &chain = runtime.blockchain();
  auto builder = prefix
      ? economics::EpochMonetaryReportBuilder(prefix->monetary)
      : economics::EpochMonetaryReportBuilder(policy, 0, supply.initialSupply());
  auto height = prefix ? prefix->monetary.endBlock() : supply.baseHeight();
  while (height < chain.tipHeight()) {
    const auto delta = supply.deltaAtHeight(++height);
    if (!delta || delta->blockHeight() != height ||
        chain.hashAtHeight(height) != delta->blockHash()) {
      throw std::runtime_error("Missing or conflicting finalized supply delta at height " +
                               std::to_string(height));
    }
    builder.append(*delta);
  }
  const auto &report = builder.report();
  if (!report.isValid() || report.endingSupply() != supply.latestSupply() ||
      report.deltaCount() != supply.finalizedDeltaCount()) {
    throw std::runtime_error("Cannot project finalized supply. " + report.rejectionReason());
  }
  return report;
}

economics::EpochTreasuryReport treasuryReport(
    const NodeDataDirectoryConfig &directory, const NodeRuntime &runtime) {
  const auto &chain = runtime.blockchain();
  const auto base = chain.replayBase();
  const auto &governance = runtime.governanceExecutor();
  const GovernanceExecutor empty;
  const auto ids = governance.newlyExecutedTreasuryProposals(
      base ? base->state().execution.governance : empty);

  // Use committed governance to locate the sparse spending heights. The
  // original artifacts retain the pre-execution balance and approval context.
  std::set<std::uint64_t> heights;
  std::set<crypto::Hash256> remaining(ids.begin(), ids.end());
  for (const auto &id : ids) {
    heights.insert(governance.proposalSnapshot(id).executedAtHeight);
  }
  std::vector<economics::TreasuryExecutionEvidence> evidence;
  for (const auto height : heights) {
    const auto record = runtime.finalizationRegistry().findRecordForHeight(height);
    const auto artifact = FinalizedBlockArtifactCodec::readBlockArtifactFile(
        FinalizedBlockStore::blockFilePath(directory, height));
    const auto &section = artifact.treasurySection();
    if (!record || !record->matchesBlock(artifact.block()) ||
        artifact.finalizedRecord().encode() != record->encode() ||
        chain.hashAtHeight(height) != artifact.block().hash() ||
        !FinalizedTreasurySectionValidator::validate(section).passed()) {
      throw std::runtime_error("Invalid finalized treasury artifact at height " +
                               std::to_string(height));
    }
    for (const auto &item : section.executionEvidence()) {
      const auto &spend = item.spendRecord();
      if (spend.executedAtBlock() != height || !remaining.erase(spend.proposalId())) {
        throw std::runtime_error("Treasury evidence differs from finalized executions.");
      }
      const auto snapshot = governance.proposalSnapshot(spend.proposalId());
      if (snapshot.executedAtHeight != height ||
          snapshot.treasuryBalanceBeforeExecution != spend.treasuryBalanceBefore() ||
          snapshot.payload.treasuryRecipient() != spend.recipientAddress() ||
          snapshot.payload.treasuryAmountRaw() != spend.amount().rawUnits() ||
          snapshot.payload.treasuryPurpose() != spend.purpose()) {
        throw std::runtime_error("Treasury spend differs from the confirmed proposal.");
      }
      evidence.push_back(item);
    }
  }
  const auto audit = FinalizedTreasuryAudit::auditEvidence(0, evidence);
  if (!remaining.empty() || !audit.passed()) {
    throw std::runtime_error("Cannot project finalized treasury evidence. " + audit.reason());
  }
  return audit.rebuiltReport();
}

} // namespace

void CommittedEpochReports::refresh(const NodeDataDirectoryConfig &directory,
                                    const NodeRuntime &runtime,
                                    const NodeRuntimeManifest &manifest) {
  const auto published = NodeDataDirectory::loadManifest(directory);
  if (!published.loaded() || published.manifest().toFileContents() != manifest.toFileContents())
    throw std::runtime_error("Epoch reports require the published finalized history.");
  project(directory, runtime, manifest);
}

void CommittedEpochReports::project(const NodeDataDirectoryConfig &directory,
                                    const NodeRuntime &runtime,
                                    const NodeRuntimeManifest &manifest) {
  const auto &chain = runtime.blockchain();
  const auto &supply = runtime.supplyState();
  const auto &genesis = runtime.config().genesisConfig();
  const auto base = chain.replayBase();
  const auto genesisSupply = MonetaryFirewall::genesisSupply(genesis);
  if (!manifest.isValid() || genesis.deterministicId() != manifest.genesisConfigId() ||
      chain.baseHeight() != manifest.checkpointHeight() ||
      (chain.hasSnapshotBase() && !base) ||
      (base && (base->checkpointId() != manifest.checkpointId() ||
                base->proofHash() != manifest.checkpointProofHash() ||
                base->acceptedAt() != manifest.checkpointAcceptedAt())) ||
      chain.tipHeight() != manifest.latestBlockHeight() ||
      (chain.tipHeight() && chain.tipStateRoot() != manifest.latestStateRoot()) ||
      chain.tipHash() != manifest.latestBlockHash() ||
      runtime.finalizationRegistry().highestFinalizedHeight() != chain.tipHeight() ||
      supply.baseHeight() != chain.baseHeight() ||
      supply.initialSupply() != (base ? base->state().execution.supply : genesisSupply) ||
      supply.finalizedDeltaCount() != chain.tipHeight() - chain.baseHeight()) {
    throw std::runtime_error("Epoch reports require the published finalized history.");
  }
  if (!supply.finalizedDeltaCount()) {
    return;
  }

  const auto policy = economics::MonetaryPolicy::localnetDefault(
      genesis.networkParameters().chainId(), genesisSupply);
  const auto prefix = loadPrefix(directory, runtime, manifest, policy);
  if (prefix && prefix->treasury && prefix->monetary.endBlock() == chain.tipHeight()) {
    storage::AtomicFile::syncParent(cursorPath(directory));
    return;
  }
  const auto cash = EpochMonetaryReportStore::encode(monetaryReport(runtime, policy, prefix));
  const auto treasury = EpochTreasuryReportStore::encode(
      prefix && prefix->treasury ? *prefix->treasury : treasuryReport(directory, runtime));
  const auto marker = cursor(manifest, chain.tipHash(), cash, treasury,
                             runtime.governanceExecutor().executedProposalCount());

  // Publish the cursor last. Interrupted writes leave a detectable partial
  // projection and cannot advance the manifest, the block table or the QC.
  publishProjection(directory.epochMonetaryReportPath(), cash);
  if (!prefix || !prefix->treasury)
    publishProjection(directory.epochTreasuryReportPath(), treasury);
  if (readReport(directory.epochMonetaryReportPath()) != cash ||
      readReport(directory.epochTreasuryReportPath()) != treasury)
    throw std::runtime_error("Epoch reports changed before cursor publication.");
  publishProjection(cursorPath(directory), marker);
}

} // namespace nodo::node
