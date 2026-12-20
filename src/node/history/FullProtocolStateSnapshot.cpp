#include "node/history/FullProtocolStateSnapshot.hpp"

#include "serialization/ObjectCodec.hpp"
#include "crypto/Hash256.hpp"
#include "node/AccountabilityWindow.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/history/CheckpointService.hpp"
#include "node/FastSyncSnapshotVerifier.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/StakeBacking.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1MerkleTree.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <span>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

// Validator sets change at most once per epoch, so a window covering the
// evidence age holds at most ~22 sets; this generous cap bounds decoding.
constexpr std::uint32_t kMaxWindowSets = 4096;

std::vector<unsigned char>
encodeWindow(const core::ValidatorSetHistory &window) {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(window.firstRecordedHeight());
  writer.writeUInt64(window.highestRecordedHeight());
  const auto &changes = window.recordedChanges();
  writer.writeUInt32(static_cast<std::uint32_t>(changes.size()));
  for (const auto &[height, registry] : changes) {
    writer.writeUInt64(height);
    writer.writeString(ValidatorsDomainCodec::encode(registry));
  }
  return writer.bytes();
}

core::ValidatorSetHistory decodeWindow(const std::vector<unsigned char> &bytes,
                                       std::uint64_t maxBytes) {
  serialization::CanonicalReader reader(bytes,
                                        static_cast<std::size_t>(maxBytes));
  const std::uint64_t first = reader.readUInt64();
  const std::uint64_t highest = reader.readUInt64();
  const std::uint32_t count = reader.readUInt32();
  if (count == 0 || count > kMaxWindowSets) {
    throw std::invalid_argument("Validator-set window count is out of range.");
  }
  std::map<std::uint64_t, core::ValidatorRegistry> changes;
  std::uint64_t previousHeight = 0;
  for (std::uint32_t index = 0; index < count; ++index) {
    const std::uint64_t height = reader.readUInt64();
    if (index > 0 && height <= previousHeight) {
      throw std::invalid_argument("Validator-set window is not ordered.");
    }
    previousHeight = height;
    changes.emplace(height, ValidatorsDomainCodec::decode(reader.readString()));
  }
  reader.requireFullyConsumed();
  std::optional<core::ValidatorSetHistory> window =
      core::ValidatorSetHistory::restore(first, highest, std::move(changes));
  if (!window) {
    throw std::invalid_argument("Validator-set window is invalid.");
  }
  return *window;
}

std::int64_t checkedMinimumFee(const config::GenesisConfig &genesisConfig) {
  const std::uint64_t raw =
      genesisConfig.networkParameters().minimumFeeRawUnits();
  if (raw >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw std::overflow_error("Minimum fee exceeds the Amount range.");
  }
  return static_cast<std::int64_t>(raw);
}

CheckpointVerificationResult reject(CheckpointVerificationStatus status,
                                    std::string reason) {
  return CheckpointVerificationResult::rejected(status, std::move(reason));
}

} // namespace

FullProtocolStateSnapshot::FullProtocolStateSnapshot()
    : m_state(), m_consensusWindow() {}

FullProtocolStateSnapshot::FullProtocolStateSnapshot(
    FastSyncSnapshot state, core::ValidatorSetHistory consensusWindow,
    EpochCheckpoint epoch, ArchiveFrontier archive)
    : m_state(std::move(state)),
      m_consensusWindow(std::move(consensusWindow)),
      m_epoch(std::move(epoch)), m_archive(std::move(archive)) {}

const FastSyncSnapshot &FullProtocolStateSnapshot::state() const {
  return m_state;
}

const core::ValidatorSetHistory &
FullProtocolStateSnapshot::consensusWindow() const {
  return m_consensusWindow;
}

std::uint64_t FullProtocolStateSnapshot::height() const {
  return m_state.blockHeight();
}

std::uint64_t
FullProtocolStateSnapshot::consensusWindowStart(std::uint64_t height) {
  constexpr std::uint64_t age = AccountabilityWindow::kEvidenceMaxAgeBlocks;
  if (height == std::numeric_limits<std::uint64_t>::max()) {
    throw std::overflow_error("Snapshot height overflows the next height.");
  }
  return height + 1 > age ? height + 1 - age : 1;
}

crypto::Hash256 FullProtocolStateSnapshot::consensusContextDigest() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_consensusWindow.firstRecordedHeight());
  writer.writeUInt64(m_consensusWindow.highestRecordedHeight());
  const auto &changes = m_consensusWindow.recordedChanges();
  writer.writeUInt32(static_cast<std::uint32_t>(changes.size()));
  for (const auto &[height, registry] : changes) {
    writer.writeUInt64(height);
    // The same per-set commitment quorum certificates carry.
    writer.writeHash(registry.validatorSetRoot());
  }
  return crypto::taggedHash("HISTORY/SET-WINDOW", writer.bytes());
}

std::vector<unsigned char> FullProtocolStateSnapshot::encode() const {
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::CONTINUATION_SNAPSHOT);
  writer.writeString(m_state.encode());
  writer.writeBytes(encodeWindow(m_consensusWindow));
  writer.writeString(m_epoch.encode());
  writer.writeString(m_archive.encode());
  return writer.bytes();
}

FullProtocolStateSnapshot
FullProtocolStateSnapshot::decode(const std::vector<unsigned char> &bytes,
                                  std::uint64_t maxBytes) {
  if (bytes.empty() || bytes.size() > maxBytes) {
    throw std::invalid_argument("Snapshot encoding size is out of range.");
  }
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::CONTINUATION_SNAPSHOT, bytes,
      static_cast<std::size_t>(maxBytes));
  const std::string stateBytes = reader.readString();
  const std::vector<unsigned char> windowBytes = reader.readBytes();
  const auto bounded = [&](std::size_t limit) {
    const auto length = reader.readUInt32();
    if (length > limit) throw std::invalid_argument("Oversized snapshot continuation field.");
    return reader.readRaw(length);
  };
  const auto epoch = bounded(EpochCheckpoint::kMaxBytes);
  const auto archive = bounded(ArchiveFrontier::kMaxBytes);
  reader.requireFullyConsumed();

  FullProtocolStateSnapshot snapshot(FastSyncSnapshot::decode(stateBytes),
                                     decodeWindow(windowBytes, maxBytes),
                                     EpochCheckpoint::decode(epoch), ArchiveFrontier::decode(archive));
  if (snapshot.encode() != bytes) {
    throw std::invalid_argument("Snapshot encoding is not canonical.");
  }
  return snapshot;
}

crypto::Hash256 FullProtocolStateSnapshot::digest(std::uint32_t chunkBytes) const {
  return digestOfEncoding(encode(), chunkBytes);
}

crypto::Hash256 FullProtocolStateSnapshot::digestOfEncoding(
    const std::vector<unsigned char> &encoded, std::uint32_t chunkBytes) {
  if (encoded.empty() || chunkBytes == 0) {
    throw std::invalid_argument("Snapshot digest needs bytes and a chunk size.");
  }
  const std::uint64_t chunks = (encoded.size() - 1) / chunkBytes + 1;
  if (chunks > serialization::V1MerkleTree::kMaxLeaves) {
    throw std::length_error("Snapshot has too many chunks.");
  }
  std::vector<serialization::V1MerkleTree::Digest> leaves;
  leaves.reserve(static_cast<std::size_t>(chunks));
  const std::span<const unsigned char> all(encoded);
  for (std::uint64_t index = 0; index < chunks; ++index) {
    const std::size_t offset = static_cast<std::size_t>(index * chunkBytes);
    const std::size_t length =
        std::min<std::size_t>(chunkBytes, encoded.size() - offset);
    leaves.push_back(serialization::V1MerkleTree::leafHash(
        "snapshot-chunk", index, all.subspan(offset, length)));
  }
  return crypto::Hash256(serialization::V1MerkleTree::rootFromLeafHashes(
      "snapshot-chunk", leaves));
}

ProtocolReplayState FullProtocolStateSnapshot::toReplayState() const {
  ProtocolReplayState state;
  state.accounts = m_state.accountStateView();
  state.execution = ProtocolDomainCodec::decodeState(m_state.protocolDomains());
  state.validatorSetHistory = m_consensusWindow;
  state.stateRoot = m_state.stateRoot();
  return state;
}

FullProtocolStateSnapshot FullProtocolStateSnapshot::fromReplayState(
    const config::GenesisConfig &genesisConfig, std::uint64_t height,
    const crypto::Hash256 &blockHash, std::int64_t blockTimestamp,
    const ProtocolReplayState &replayState, EpochCheckpoint epoch, ArchiveFrontier archive) {
  const auto parameters = config::HistoryParameters::forNetwork(genesisConfig.networkParameters().networkName());
  if (epoch.height() != height || epoch.blockHash() != blockHash ||
      archive.count() != parameters.sealedSegmentCount(height))
    throw std::invalid_argument("Snapshot continuation state belongs to another height.");
  // createdAt is the block timestamp so every honest node encodes the same
  // bytes and therefore derives the same snapshot digest.
  FastSyncSnapshot state = FastSyncSnapshot::fromReplayState(
      genesisConfig, height, blockHash, replayState, blockTimestamp);
  if (replayState.validatorSetHistory.highestRecordedHeight() != height + 1) {
    throw std::invalid_argument(
        "Replay state has not selected the validator set for the next "
        "height.");
  }
  return FullProtocolStateSnapshot(
      std::move(state),
      replayState.validatorSetHistory.windowFrom(consensusWindowStart(height)),
      std::move(epoch), std::move(archive));
}

FullProtocolStateSnapshot
FullProtocolStateSnapshot::fromRuntime(const NodeRuntime &runtime) {
  if (!runtime.isValid()) {
    throw std::invalid_argument("Cannot snapshot an invalid runtime.");
  }
  const config::GenesisConfig &genesisConfig = runtime.config().genesisConfig();
  const ProtocolReplayState replay =
      ProtocolStateTransition::replayStateFromRuntime(
          runtime, checkedMinimumFee(genesisConfig));
  const auto &chain = runtime.blockchain();
  const auto parameters = config::HistoryParameters::forNetwork(genesisConfig.networkParameters().networkName());
  const auto base = chain.replayBase();
  auto archive = base ? base->archive() : ArchiveFrontier{};
  const auto source = CheckpointService::runtimeBlockSource(runtime);
  const auto &id = genesisConfig.networkParameters().chainId();
  while (archive.count() < parameters.sealedSegmentCount(chain.tipHeight())) {
    archive.append(archive::ArchiveSegmentBuilder::build(parameters, id, archive.count(), source).commitment());
  }
  return fromReplayState(genesisConfig, chain.tipHeight(), chain.tipHash(),
                         chain.tipTimestamp(), replay,
                         EpochCheckpoint::capture(id, chain, replay.validatorSetHistory,
                                                  runtime.finalizationRegistry(), chain.tipHeight()),
                         std::move(archive));
}

CheckpointVerificationResult
FullProtocolStateSnapshotVerifier::verifyAgainstCheckpoint(
    const FullProtocolStateSnapshot &snapshot,
    const FinalizedStateCheckpoint &checkpoint,
    const config::GenesisConfig &genesisConfig,
    const config::HistoryParameters &parameters) {
  using Status = CheckpointVerificationStatus;
  if (!checkpoint.isStructurallyValid() || !parameters.isValid()) {
    return reject(Status::MALFORMED, "checkpoint or parameters are invalid");
  }
  const FinalizedStateCheckpointFields &cp = checkpoint.fields();
  const FastSyncSnapshot &state = snapshot.state();

  const FastSyncSnapshotVerificationResult identity =
      FastSyncSnapshotVerifier::verifyForGenesis(state, genesisConfig);
  if (!identity.accepted() || state.genesisConfigId() != cp.genesisConfigId ||
      state.chainId() != cp.chainId || state.networkName() != cp.networkName) {
    return reject(Status::IDENTITY_MISMATCH,
                  "snapshot identity does not match genesis and checkpoint: " +
                      identity.reason());
  }
  if (state.blockHeight() != cp.height || state.blockHash() != cp.blockHash ||
      state.createdAt() != cp.blockTimestamp) {
    return reject(Status::BLOCK_MISMATCH,
                  "snapshot is not for the checkpoint block");
  }
  if (state.stateRoot() != cp.stateRoot ||
      state.accountRoot() != cp.accountsRoot ||
      !state.verifiesProtocolStateRoot()) {
    return reject(Status::STATE_MISMATCH,
                  "snapshot state does not reproduce the checkpoint state "
                  "root");
  }

  const core::ValidatorSetHistory &window = snapshot.consensusWindow();
  const std::uint64_t height = cp.height;
  try {
    if (!window.isValid() ||
        !window.changesOnlyAtBoundaries(NODO_VALIDATOR_EPOCH_BLOCKS) ||
        window.firstRecordedHeight() !=
            FullProtocolStateSnapshot::consensusWindowStart(height) ||
        window.highestRecordedHeight() != height + 1) {
      return reject(Status::CONSENSUS_CONTEXT_MISMATCH,
                    "validator-set window does not cover the evidence age");
    }
    const core::ValidatorRegistry &atHeight = window.setAt(height);
    const core::ValidatorRegistry &next = window.setAt(height + 1);
    if (atHeight.validatorSetRoot() != cp.validatorSetRoot ||
        atHeight.validatorSetRoot() !=
            checkpoint.quorumCertificate().validatorSetRoot() ||
        next.validatorSetRoot() != cp.nextValidatorSetRoot ||
        snapshot.consensusContextDigest() != cp.consensusContextDigest) {
      return reject(Status::CONSENSUS_CONTEXT_MISMATCH,
                    "validator-set window does not match the checkpoint");
    }
    // The next set is not free data: it is the deterministic projection of
    // the committed validators domain.
    const ProtocolExecutionState execution =
        ProtocolDomainCodec::decodeState(state.protocolDomains());
    StakeBacking::verify(state.accountStateView(), execution, height, &genesisConfig);
    StakeBacking::verifyWindow(execution, window, genesisConfig);
    snapshot.epoch().verify(height, cp.blockHash, window, checkpoint.quorumCertificate());
    snapshot.epoch().verifyScoreOwners(execution.staking);
    if (snapshot.archive().count() != cp.archiveSealedSegmentCount ||
        snapshot.archive().root() != cp.archiveIndexRoot)
      return reject(Status::STATE_MISMATCH, "archive frontier differs from the checkpoint");
    const core::ValidatorRegistry expectedNext =
        ValidatorSetSchedule::isBoundary(height)
            ? ValidatorSetSchedule::project(
                  atHeight, execution.validators,
                  height / NODO_VALIDATOR_EPOCH_BLOCKS + 1, &execution.staking)
            : atHeight;
    if (expectedNext.encode() != next.encode()) {
      return reject(Status::CONSENSUS_CONTEXT_MISMATCH,
                    "next validator set is not the deterministic projection");
    }
  } catch (const std::exception &error) {
    return reject(Status::CONSENSUS_CONTEXT_MISMATCH,
                  std::string("validator-set window is unusable: ") +
                      error.what());
  }

  try {
    const std::vector<unsigned char> encoded = snapshot.encode();
    if (encoded.size() > parameters.maxSnapshotBytes() ||
        FullProtocolStateSnapshot::digestOfEncoding(
            encoded, parameters.snapshotChunkBytes()) != cp.snapshotDigest) {
      return reject(Status::SNAPSHOT_DIGEST_MISMATCH,
                    "snapshot digest does not match the checkpoint");
    }
  } catch (const std::exception &error) {
    return reject(Status::SNAPSHOT_DIGEST_MISMATCH, error.what());
  }
  return CheckpointVerificationResult::accepted();
}

} // namespace nodo::node
