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

void seedCommitments(const HistoryStore &store, const config::GenesisConfig &genesis,
                     const config::HistoryParameters &params) {
  const auto length = params.archiveSegmentBlocks();
  const auto piece = params.archivePieceBytes();
  for (std::uint64_t i = 0; i < params.sealedSegmentCount(8); ++i) {
    const archive::ArchiveSegmentCommitment segment(
        genesis.networkParameters().chainId(), i, i * length + 1, (i + 1) * length,
        piece, piece, 1, test::testHash("piece-" + std::to_string(i)),
        test::testHash("last-" + std::to_string(i)));
    require(store.saveSegmentCommitment(segment).stored(), "Missing fixture commitment");
  }
}

void checkPublication(const config::GenesisConfig &genesis, bool fragmented) {
  const ScratchDirectory temp;
  const HistoryStore store{NodeDataDirectoryConfig(temp.path)};
  const auto params = config::HistoryParameters::developmentLocal();
  seedCommitments(store, genesis, params);
  const auto header = test::authenticatedHeader(8, genesis);
  auto replay = header.replayBase()->state();
  replay.parentHeader = header.blockHeader();
  const auto before = FastSyncSnapshot::stateRestorationsForTesting();
  const auto artifacts = CheckpointService::build(
      genesis, params, 8, header.hash(), header.previousHash(), header.timestamp(),
      replay, header.quorumCertificate(), header.replayBase()->epoch(), store, {});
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
} // namespace

int main() {
  try {
    const auto genesis = config::GenesisRegistry::get("localnet").genesis();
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
