#include "../common/HashTestSupport.hpp"
#include "config/NetworkParameters.hpp"
#include "config/ProtocolVersion.hpp"
#include "consensus/ConsensusRecoveryStore.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/KeyStore.hpp"
#include "crypto/PublicKey.hpp"
#include "node/NodeDataDirectory.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::crypto::KeyPair;
using nodo::crypto::PublicKey;
using nodo::node::NodeDataDirectory;
using nodo::node::NodeDataDirectoryConfig;
using nodo::node::NodeDataDirectoryInitStatus;
using nodo::node::NodeDataDirectoryReadStatus;
using nodo::p2p::PeerInfo;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

std::filesystem::path tempPath(const std::string &suffix) {
  return std::filesystem::temp_directory_path() /
         ("nodo-node-data-directory-tests-" + suffix);
}

PublicKey publicKey(const std::string &suffix) {
  return KeyPair::createDeterministicBls12381KeyPair(
             "node-data-directory-validator-key-" + suffix)
      .publicKey();
}

BootstrapValidatorConfig validator(const std::string &suffix) {
  return BootstrapValidatorConfig::funded(KeyPair::createDeterministicBls12381KeyPair(
                                      "node-data-directory-validator-key-" + suffix), 1, 1'000'000,
                                  "node-data-directory-validator-" + suffix);
}

GenesisConfig genesisConfig(const std::string &chainId = "nodo-data-dir-test") {
  return GenesisConfig(NetworkParameters(nodo::config::NetworkParameterValues{
                           .chainId = chainId,
                           .networkName = "nodo-data-dir-network",
                           .protocolVersion = nodo::config::kProtocolVersion,
                           .epochDurationSeconds = 60,
                           .minimumValidatorCount = 1,
                           .quorumThresholdNumerator = 2,
                           .quorumThresholdDenominator = 3,
                           .maxTransactionsPerBlock = 1000,
                           .maxPeerCount = 32,
                       }),
                       kTimestamp,
                       {validator(chainId + "-a"), validator(chainId + "-b")},
                       "nodo-data-dir-genesis");
}

PeerInfo localPeer() {
  return PeerInfo("local-test-peer", "127.0.0.1:9100", nodo::config::kProtocolVersion, 0,
                  kTimestamp);
}

void clean(const std::filesystem::path &path) {
  std::error_code error;
  std::filesystem::remove_all(path, error);
}

void testInitializeCreatesDurableFiles() {
  const std::filesystem::path path = tempPath("init");

  clean(path);

  const NodeDataDirectoryConfig config(path);

  const auto result = NodeDataDirectory::initialize(
      config, genesisConfig(), localPeer(), kTimestamp + 10);

  requireCondition(result.initialized(),
                   "Node data directory should initialize.");

  requireCondition(
      std::filesystem::exists(config.manifestPath()) &&
          std::filesystem::exists(config.storageSchemaVersionPath()) &&
          std::filesystem::exists(config.genesisConfigPath()) &&
          std::filesystem::exists(config.localPeerPath()) &&
          std::filesystem::exists(config.runtimeSnapshotPath()) &&
          std::filesystem::exists(config.consensusRecoveryPath()) &&
          std::filesystem::is_directory(
              config.pendingSlashingEvidenceDirectoryPath()),
      "Initialization should create durable files.");

  const auto recoveredRound = nodo::consensus::ConsensusRecoveryStore::load(
      config.consensusRecoveryPath());

  requireCondition(
      recoveredRound.has_value() && recoveredRound->height() == 1 &&
          recoveredRound->round() == 1,
      "Initialization should persist the consensus recovery round.");

  requireCondition(NodeDataDirectory::loadManifest(config).loaded(),
                   "Manifest should load after initialization.");

  const auto loaded = NodeDataDirectory::loadManifest(config);

  requireCondition(
      loaded.loaded() && !loaded.manifest().latestStateRoot().isZero(),
      "Initialized manifest should include a non-empty latestStateRoot.");

  {
    std::ifstream manifestFile(config.manifestPath());
    const std::string manifestContents(
        (std::istreambuf_iterator<char>(manifestFile)),
        std::istreambuf_iterator<char>());

    requireCondition(
        manifestContents.find("latestStateRoot=" +
                              loaded.manifest().latestStateRoot().toHex()) !=
            std::string::npos,
        "Manifest file should persist latestStateRoot.");
  }

  clean(path);
}

void testRejectsUnknownStorageSchemaVersion() {
  const std::filesystem::path path = tempPath("unknown-storage-schema");

  clean(path);

  const NodeDataDirectoryConfig config(path);

  requireCondition(NodeDataDirectory::initialize(config, genesisConfig(),
                                                 localPeer(), kTimestamp + 15)
                       .initialized(),
                   "Data directory should initialize before schema tampering.");

  {
    std::ofstream schemaFile(config.storageSchemaVersionPath(),
                             std::ios::trunc);
    schemaFile << "NODO_STORAGE_SCHEMA_VERSION_V1\n"
               << "schemaId=NODO_NODE_DATA_DIRECTORY\n"
               << "version=999\n"
               << "minimumCompatibleVersion=999\n";
  }

  const auto loaded = NodeDataDirectory::loadManifest(config);

  requireCondition(
      !loaded.loaded() &&
          loaded.reason().find("storage schema") != std::string::npos,
      "Node data directory should reject an unknown storage schema version.");

  clean(path);
}

void testInitializeIsIdempotentForSameGenesis() {
  const std::filesystem::path path = tempPath("idempotent");

  clean(path);

  const NodeDataDirectoryConfig config(path);

  requireCondition(NodeDataDirectory::initialize(config, genesisConfig(),
                                                 localPeer(), kTimestamp + 20)
                       .initialized(),
                   "First initialization should succeed.");

  const auto second = NodeDataDirectory::initialize(
      config, genesisConfig(), localPeer(), kTimestamp + 21);

  requireCondition(
      second.alreadyInitialized(),
      "Second initialization with same genesis should be idempotent.");

  clean(path);
}

void testInitializeRejectsGenesisVerifierFailure() {
  const std::filesystem::path path = tempPath("genesis-verifier-reject");

  clean(path);

  const NodeDataDirectoryConfig config(path);

  const GenesisConfig duplicateGenesis(
      NetworkParameters::developmentLocal(), kTimestamp,
      {validator("duplicate"), validator("duplicate")}, "duplicate-genesis");

  const auto result = NodeDataDirectory::initialize(
      config, duplicateGenesis, localPeer(), kTimestamp + 25);

  requireCondition(
      result.status() == NodeDataDirectoryInitStatus::INVALID_GENESIS_CONFIG &&
          result.reason().find("Genesis verification failed") !=
              std::string::npos,
      "Node data directory initialization should require GenesisVerifier.");

  clean(path);
}

void testRejectsDifferentGenesisInExistingDirectory() {
  const std::filesystem::path path = tempPath("different-genesis");

  clean(path);

  const NodeDataDirectoryConfig config(path);

  requireCondition(
      NodeDataDirectory::initialize(config, genesisConfig("nodo-data-dir-a"),
                                    localPeer(), kTimestamp + 30)
          .initialized(),
      "Initial genesis should initialize.");

  const auto second = NodeDataDirectory::initialize(
      config, genesisConfig("nodo-data-dir-b"), localPeer(), kTimestamp + 31);

  requireCondition(
      second.status() ==
          NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
      "Different genesis should be rejected in existing directory.");

  clean(path);
}

void testMissingDirectoryStatusFailsSafely() {
  const std::filesystem::path path = tempPath("missing");

  clean(path);

  const auto loaded =
      NodeDataDirectory::loadManifest(NodeDataDirectoryConfig(path));
  requireCondition(
      !loaded.loaded() &&
          loaded.status() == NodeDataDirectoryReadStatus::NOT_INITIALIZED,
      "Missing directory should report NOT_INITIALIZED.");
}

std::map<std::string, std::string>
snapshotDirectoryBytes(const std::filesystem::path &root) {
  std::map<std::string, std::string> snapshot;
  if (!std::filesystem::exists(root)) {
    return snapshot;
  }
  for (const auto &entry :
       std::filesystem::recursive_directory_iterator(root)) {
    const std::string rel =
        std::filesystem::relative(entry.path(), root).generic_string();
    if (entry.is_directory()) {
      snapshot.emplace(rel + "/", "<DIR>");
      continue;
    }
    std::ifstream in(entry.path(), std::ios::binary);
    std::string contents((std::istreambuf_iterator<char>(in)),
                         std::istreambuf_iterator<char>());
    snapshot.emplace(rel, std::move(contents));
  }
  return snapshot;
}

void testMissingManifestRejectsReinitWithHistoryOrOlderSchema() {
  // Case 1: Existing installation missing manifest.nodo and running older schema 4.
  {
    const std::filesystem::path path = tempPath("missing-manifest-schema-4");
    clean(path);
    const NodeDataDirectoryConfig config(path);
    requireCondition(NodeDataDirectory::initialize(config, genesisConfig(),
                                                   localPeer(), kTimestamp + 40)
                         .initialized(),
                     "Initial directory setup should succeed.");
    {
      std::ofstream schemaFile(config.storageSchemaVersionPath(),
                               std::ios::binary | std::ios::trunc);
      schemaFile << "NODO_STORAGE_SCHEMA_VERSION_V1\n"
                 << "schemaId=NODO_NODE_DATA_DIRECTORY\n"
                 << "version=4\n"
                 << "minimumCompatibleVersion=4\n";
    }
    {
      std::ofstream blockFile(config.blocksDirectoryPath() / "block_1.nodo",
                              std::ios::binary | std::ios::trunc);
      blockFile << "synthetic-block-1-history";
    }
    std::filesystem::remove(config.manifestPath());

    const auto before = snapshotDirectoryBytes(path);
    const auto readRes = NodeDataDirectory::loadManifest(config);
    requireCondition(
        !readRes.loaded() &&
            readRes.status() == NodeDataDirectoryReadStatus::INVALID_MANIFEST &&
            readRes.reason().find("manifest.nodo") != std::string::npos,
        "Directory with schema 4 and missing manifest must fail as INVALID_MANIFEST.");

    const auto initRes = NodeDataDirectory::initialize(
        config, genesisConfig(), localPeer(), kTimestamp + 41);
    requireCondition(
        !initRes.success() &&
            initRes.reason().find("manifest.nodo") != std::string::npos,
        "Initialize must refuse to overwrite an older schema directory missing manifest.");
    requireCondition(snapshotDirectoryBytes(path) == before,
                     "Rejected initialize must not modify or create any files.");
    clean(path);
  }

  // Case 2: Directory containing only blocks history without manifest or schema.
  {
    const std::filesystem::path path = tempPath("missing-manifest-blocks-only");
    clean(path);
    const NodeDataDirectoryConfig config(path);
    std::filesystem::create_directories(config.blocksDirectoryPath());
    {
      std::ofstream blockFile(config.blocksDirectoryPath() / "block_1.nodo",
                              std::ios::binary | std::ios::trunc);
      blockFile << "persisted-block-history";
    }

    const auto before = snapshotDirectoryBytes(path);
    const auto readRes = NodeDataDirectory::loadManifest(config);
    requireCondition(
        !readRes.loaded() &&
            readRes.status() == NodeDataDirectoryReadStatus::INVALID_MANIFEST,
        "Directory with blocks/ and missing manifest must report INVALID_MANIFEST.");

    const auto initRes = NodeDataDirectory::initialize(
        config, genesisConfig(), localPeer(), kTimestamp + 42);
    requireCondition(
        !initRes.success(),
        "Initialize must reject a directory with existing blocks/ history.");
    requireCondition(snapshotDirectoryBytes(path) == before,
                     "Blocks-only directory must remain intact after rejected init.");
    clean(path);
  }

  // Case 3: Pre-genesis ceremony directory containing only keys/ must still initialize.
  {
    const std::filesystem::path path = tempPath("pre-genesis-keys-only");
    clean(path);
    const NodeDataDirectoryConfig config(path);
    const auto keyCreated = nodo::crypto::KeyStore::createLocalKey(
        config.keysDirectoryPath(), "owner",
        nodo::crypto::KeyStoreKeyType::USER, "ceremony-owner-seed",
        kTimestamp + 43, {}, "localnet");
    requireCondition(keyCreated.success(),
                     "Pre-genesis key creation should succeed.");

    const auto readBefore = NodeDataDirectory::loadManifest(config);
    requireCondition(
        !readBefore.loaded() &&
            readBefore.status() == NodeDataDirectoryReadStatus::NOT_INITIALIZED,
        "Keys-only directory should be reported as NOT_INITIALIZED.");

    const auto initRes = NodeDataDirectory::initialize(
        config, genesisConfig(), localPeer(), kTimestamp + 44);
    requireCondition(
        initRes.initialized(),
        "Initialize must succeed in a directory containing only pre-genesis keys.");
    requireCondition(std::filesystem::exists(keyCreated.path()),
                     "Pre-genesis key file must be preserved during initialization.");
    clean(path);
  }
}

void testRepeatInitRejectsMismatchedNetworkIdentifiersWithoutWrites() {
  struct Mutation {
    const char *label;
    const char *from;
    const char *to;
  };
  const std::string protoFrom =
      std::string("protocolVersion=") + nodo::config::kProtocolVersion;
  const std::vector<Mutation> mutations = {
      {"protocolVersion", protoFrom.c_str(), "protocolVersion=nodo/0.13"},
      {"chainId", "chainId=nodo-data-dir-test", "chainId=nodo-data-dir-other"},
      {"networkName", "networkName=nodo-data-dir-network",
       "networkName=localnet-soak"},
  };

  for (const auto &m : mutations) {
    const std::filesystem::path path =
        tempPath(std::string("repeat-init-mismatch-") + m.label);
    clean(path);
    const NodeDataDirectoryConfig config(path);
    requireCondition(NodeDataDirectory::initialize(config, genesisConfig(),
                                                   localPeer(), kTimestamp + 50)
                         .initialized(),
                     "Initial directory setup should succeed.");

    // Intact repeat init must remain idempotent.
    requireCondition(NodeDataDirectory::initialize(config, genesisConfig(),
                                                   localPeer(), kTimestamp + 51)
                         .alreadyInitialized(),
                     "Repeat init on intact directory must remain idempotent.");

    // Modify one network identifier in manifest while preserving genesisConfigId.
    std::string contents;
    {
      std::ifstream in(config.manifestPath(), std::ios::binary);
      contents.assign((std::istreambuf_iterator<char>(in)),
                      std::istreambuf_iterator<char>());
    }
    const std::size_t pos = contents.find(m.from);
    requireCondition(pos != std::string::npos,
                     std::string("Expected field in manifest: ") + m.from);
    contents.replace(pos, std::string(m.from).size(), m.to);
    {
      std::ofstream out(config.manifestPath(),
                        std::ios::binary | std::ios::trunc);
      out.write(contents.data(), static_cast<std::streamsize>(contents.size()));
    }

    const auto before = snapshotDirectoryBytes(path);
    const auto res = NodeDataDirectory::initialize(
        config, genesisConfig(), localPeer(), kTimestamp + 52);
    requireCondition(
        res.status() ==
            NodeDataDirectoryInitStatus::EXISTS_WITH_DIFFERENT_GENESIS,
        std::string("Repeat init must reject mismatched ") + m.label);
    requireCondition(snapshotDirectoryBytes(path) == before,
                     std::string("Rejected repeat init modified files for ") +
                         m.label);
    clean(path);
  }
}

} // namespace

int main() {
  try {
    testInitializeCreatesDurableFiles();
    testRejectsUnknownStorageSchemaVersion();
    testInitializeIsIdempotentForSameGenesis();
    testInitializeRejectsGenesisVerifierFailure();
    testRejectsDifferentGenesisInExistingDirectory();
    testMissingDirectoryStatusFailsSafely();
    testMissingManifestRejectsReinitWithHistoryOrOlderSchema();
    testRepeatInitRejectsMismatchedNetworkIdentifiersWithoutWrites();

    std::cout << "Nodo node data directory tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo node data directory tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
