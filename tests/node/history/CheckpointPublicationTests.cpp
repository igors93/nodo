#include "../../common/AuthenticatedCheckpointFixture.hpp"
#include "../../common/TestFramework.hpp"
#include "node/history/CheckpointService.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <type_traits>

namespace {
using namespace nodo;
using namespace nodo::node;
using nodo::storage::AtomicFile;
using nodo::test::require;

static_assert(!std::is_aggregate_v<CheckpointArtifacts>);
static_assert(std::is_const_v<decltype(CheckpointArtifacts::checkpoint)>);
static_assert(std::is_const_v<decltype(CheckpointArtifacts::snapshotBytes)>);

struct ScratchDirectory {
  std::filesystem::path path = std::filesystem::temp_directory_path() /
      ("nodo-checkpoint-publication-" +
       std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ScratchDirectory() {
    require(std::filesystem::create_directory(path), "Expected a new test directory");
  }
  ~ScratchDirectory() {
    AtomicFile::setFaultHookForTesting(nullptr);
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
  }
};

// Isolated archive input for the locally signed header fixtures. No chain
// installation, replica authorization or retention decision uses these rows.
archive::ArchivedBlock fixtureRow(std::uint64_t height,
                                  const core::AuthenticatedCheckpointHeader &header) {
  if (height == header.height()) return {header.hash(), header.blockHeader().encode()};
  const auto bytes = "archive-row-" + std::to_string(height);
  return {test::testHash(bytes), bytes};
}

void checkPublication(const config::GenesisConfig &genesis, bool fragmented) {
  const ScratchDirectory temp;
  const HistoryStore store{NodeDataDirectoryConfig(temp.path)};
  const auto params = config::HistoryParameters::developmentLocal();
  const auto header = test::authenticatedHeader(8, genesis);
  const archive::ArchivedBlockSource source = [&](std::uint64_t h) { return fixtureRow(h, header); };
  for (std::uint64_t i = 0; i < params.sealedSegmentCount(8); ++i) {
    const auto built = archive::ArchiveSegmentBuilder::build(
        params, genesis.networkParameters().chainId(), i, source);
    require(store.saveSegmentCommitment(built.commitment()).stored(), "Missing fixture commitment");
  }
  auto replay = header.replayBase()->state();
  replay.parentHeader = header.blockHeader();
  const auto before = FastSyncSnapshot::stateRestorationsForTesting();
  const auto artifacts = CheckpointService::build(
      genesis, params, 8, header.hash(), header.previousHash(), header.timestamp(),
      replay, header.quorumCertificate(), header.replayBase()->epoch(), store, source);
  const config::GenesisConfig unrelated(
      genesis.networkParameters(), genesis.genesisTimestamp(), genesis.bootstrapValidators(),
      genesis.genesisAccounts(), "other-genesis");
  require(CheckpointService::persist(store, unrelated, artifacts).status ==
              CheckpointCreationStatus::FAILED &&
              !store.loadCheckpoint(8) && !std::filesystem::exists(store.snapshotPath(8)),
          "Publication reused verification from a different genesis");
  const auto saved = CheckpointService::persist(store, genesis, artifacts);
  require(saved.status == CheckpointCreationStatus::CREATED, saved.reason);
  const auto snapshot = store.loadSnapshot(8, params.maxSnapshotBytes());
  require(snapshot && snapshot->state().protocolDomains().contains("@018.0") == fragmented &&
              snapshot->encode() == artifacts.snapshotBytes,
          "Unexpected local snapshot encoding");
  const auto retry = CheckpointService::persist(store, genesis, artifacts);
  require(retry.status == CheckpointCreationStatus::ALREADY_PRESENT &&
              FastSyncSnapshot::stateRestorationsForTesting() == before + 1,
          "Building, publishing and retrying the same snapshot must restore domains once");
  require(CheckpointService::verifyStored(store.directory(), genesis, 8).isAccepted() &&
              FastSyncSnapshot::stateRestorationsForTesting() == before + 2,
          "Standalone verification must restore the persisted domains independently");

  // Change the persisted snapshot between rename and readback.
  const auto cp = store.checkpointPath(8);
  const auto image = store.snapshotPath(8);
  require(AtomicFile::removeDurable(image), "Cannot stage a new snapshot write");
  AtomicFile::setFaultHookForTesting([](std::string_view step, const std::filesystem::path &path) {
    if (step != "atomic.rename" || path.extension() != ".snapshot") return;
    AtomicFile::setFaultHookForTesting(nullptr);
    auto bytes = AtomicFile::readTextFile(path);
    bytes.back() ^= 1;
    AtomicFile::writeTextFile(path, bytes);
  });
  const auto changed = CheckpointService::persist(store, genesis, artifacts);
  AtomicFile::setFaultHookForTesting(nullptr);
  require(changed.status == CheckpointCreationStatus::FAILED &&
              changed.reason.find("stored snapshot differs") != std::string::npos,
          "A changed snapshot passed local readback");
  require(AtomicFile::removeDurable(image) &&
              store.saveSnapshot(8, artifacts.snapshotBytes).stored(),
          "Cannot restore the verified fixture");

  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair(
      "nodo-localnet-validator-seed");
  const crypto::Bls12381SignatureProvider provider;
  const auto replaceCertificate = [&](std::uint64_t round) {
    const auto vote = crypto::Signer(key, provider).signValidatorVote(
        8, header.hash(), header.previousHash(), round,
        consensus::ValidatorVoteDecision::PRECOMMIT, header.timestamp() + 1);
    const auto qc = consensus::QuorumCertificateBuilder::buildFromVotes(
        8, header.hash(), header.previousHash(), round, {vote}, replay.validatorSetHistory.setAt(8),
        crypto::CryptoPolicy::developmentPolicy(), provider);
    require(qc.certified(), qc.reason());
    const FinalizedStateCheckpoint other(artifacts.checkpoint.fields(), qc.certificate());
    require(other.checkpointId() == artifacts.checkpoint.checkpointId() &&
                other.encode() != artifacts.checkpoint.encode() &&
                AtomicFile::removeDurable(cp) && store.saveCheckpoint(other).stored(),
            "Cannot install alternate certificate");
    return other;
  };

  // Vote timestamps can differ without changing the committed participation.
  const auto retained = replaceCertificate(1);
  const auto alternate = CheckpointService::persist(store, genesis, artifacts);
  require(alternate.status == CheckpointCreationStatus::ALREADY_PRESENT &&
              alternate.checkpoint && alternate.checkpoint->encode() == retained.encode() &&
              FastSyncSnapshot::stateRestorationsForTesting() == before + 3,
          "A different valid stored QC requires independent verification and retention");

  // Keep the same round and bitmap but pair the new vote timestamp with
  // the old signature. Only signature verification can reject this QC.
  auto mismatched = retained.encode();
  const auto original = artifacts.checkpoint.encode();
  constexpr std::size_t signatureSize = 96;
  std::copy(original.end() - signatureSize, original.end(), mismatched.end() - signatureSize);
  const auto badProof = FinalizedStateCheckpoint::decode(mismatched);
  require(AtomicFile::removeDurable(cp) && store.saveCheckpoint(badProof).stored() &&
              CheckpointService::persist(store, genesis, artifacts).status ==
                  CheckpointCreationStatus::FAILED,
          "An invalid stored QC passed with a matching round and signer bitmap");

  // A valid signature for a different round leaves the checkpoint ID
  // unchanged but disagrees with the last participation row.
  replaceCertificate(2);
  require(CheckpointService::persist(store, genesis, artifacts).status ==
              CheckpointCreationStatus::FAILED &&
              !CheckpointService::verifyStored(store.directory(), genesis, 8).isAccepted(),
          "Same checkpoint ID hid an inconsistent certificate");

  require(AtomicFile::removeDurable(cp) && AtomicFile::removeDurable(store.segmentCommitmentPath(0)),
          "Cannot stage a missing archive segment");
  require(CheckpointService::persist(store, genesis, artifacts).status ==
              CheckpointCreationStatus::FAILED,
          "Local readback skipped the stored archive commitments");
}

void checkArchiveExtension(const config::GenesisConfig &genesis) {
  const ScratchDirectory temp;
  const HistoryStore store{NodeDataDirectoryConfig(temp.path)};
  const auto params = config::HistoryParameters::developmentLocal();
  const auto first = test::authenticatedHeader(8, genesis);
  const auto second = test::authenticatedHeader(16, genesis);
  const auto third = test::authenticatedHeader(24, genesis);
  std::vector<std::uint64_t> reads;
  const archive::ArchivedBlockSource source = [&](std::uint64_t h) {
    reads.push_back(h);
    return fixtureRow(h, h <= 8 ? first : h <= 16 ? second : third);
  };
  const auto build = [&](const core::AuthenticatedCheckpointHeader &header,
                         const HistoryStore &target,
                         std::shared_ptr<const VerifiedArchivePrefix> prefix = {}) {
    auto replay = header.replayBase()->state();
    replay.parentHeader = header.blockHeader();
    reads.clear();
    return CheckpointService::build(
        genesis, params, header.height(), header.hash(), header.previousHash(), header.timestamp(),
        replay, header.quorumCertificate(), header.replayBase()->epoch(), target, source, nullptr,
        nullptr, std::move(prefix));
  };
  const auto saved = CheckpointService::persist(store, genesis, build(first, store));
  require(saved.verifiedArchive && reads.size() == 8, "Missing verified archive prefix");
  const auto extension = build(second, store, saved.verifiedArchive);
  require(reads == std::vector<std::uint64_t>{9, 10, 11, 12, 13, 14, 15, 16} &&
              extension.newSegments.size() == 2, "A verified prefix reread old bodies");
  const auto cold = build(second, store);
  require(reads.size() == 16 && extension.checkpoint.encode() == cold.checkpoint.encode() &&
              extension.snapshotBytes == cold.snapshotBytes,
          "Archive extension differs from independent reconstruction");

  const ScratchDirectory isolated;
  const HistoryStore other{NodeDataDirectoryConfig(isolated.path)};
  require(CheckpointService::persist(other, genesis, build(first, other)).verifiedArchive != nullptr,
          "Cannot seed an unrelated archive store");
  require(CheckpointService::persist(other, genesis, extension).status ==
              CheckpointCreationStatus::FAILED && !other.loadCheckpoint(16),
          "A different store accepted the process-local archive binding");

  auto published = CheckpointService::persist(store, genesis, extension);
  require(published.verifiedArchive && CheckpointService::verifyStored(
              store.directory(), genesis, 16).isAccepted(), published.reason);
  require(CheckpointService::persist(store, genesis, extension).status ==
              CheckpointCreationStatus::ALREADY_PRESENT, "Archive retry was not idempotent");

  // A changed generation cannot authorize skipping the prefix, even when
  // a replacement has identical contents.
  const auto path = store.segmentCommitmentPath(0);
  const auto bytes = AtomicFile::readTextFile(path);
  AtomicFile::writeTextFile(path, bytes);
  const auto rechecked = build(third, store, published.verifiedArchive);
  require(!rechecked.prefix && reads.size() == 24,
          "A replaced archive generation was not independently reconstructed");

  const auto original = store.loadSegmentCommitment(2).value();
  const archive::ArchiveSegmentCommitment otherPiece(
      original.chainId(), original.segmentIndex(), original.firstHeight(), original.lastHeight(),
      original.pieceBytes(), original.totalBytes(), original.pieceCount(), test::testHash("other-piece"),
      original.lastBlockHash());
  require(AtomicFile::removeDurable(store.segmentCommitmentPath(2)) &&
              store.saveSegmentCommitment(otherPiece).stored(), "Cannot alter segment commitment");
  bool refused = false;
  try { (void)build(second, store); } catch (const std::logic_error &) { refused = true; }
  require(refused && !CheckpointService::verifyStored(store.directory(), genesis, 16).isAccepted() &&
              CheckpointService::persist(store, genesis, extension).status ==
                  CheckpointCreationStatus::CONFLICT,
          "A different piece root was adopted from a previous write");
  require(AtomicFile::removeDurable(store.segmentCommitmentPath(2)) &&
              store.saveSegmentCommitment(original).stored(), "Cannot restore the new segment");
  published = CheckpointService::persist(store, genesis, extension);
  require(published.verifiedArchive != nullptr, published.reason);
  require(AtomicFile::removeDurable(store.segmentCommitmentPath(0)) &&
              !CheckpointService::verifyStored(store.directory(), genesis, 16).isAccepted() &&
              CheckpointService::persist(store, genesis, extension).status ==
                  CheckpointCreationStatus::FAILED,
          "Independent archive verification overlooked a missing historical commitment");
  refused = false;
  try { (void)build(third, store, published.verifiedArchive); }
  catch (const std::logic_error &) { refused = true; }
  require(refused, "A cached frontier concealed a removed historical segment");
}
} // namespace

int main() {
  try {
    const auto genesis = config::GenesisRegistry::get("localnet").genesis();
    checkArchiveExtension(genesis);
    checkPublication(genesis, false);
    // Exceed the per-tree fragment threshold in the genesis allocation
    // alone. No blocks or historical transfers are needed for this fixture.
    auto accounts = genesis.genesisAccounts();
    for (const char letter : {'a', 'b'})
      accounts.emplace_back(std::string(32768, letter), utils::Amount::fromRawUnits(1), 0);
    checkPublication(config::GenesisConfig(genesis.networkParameters(), genesis.genesisTimestamp(),
                                            genesis.bootstrapValidators(), std::move(accounts),
                                            genesis.genesisMemo()), true);
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
