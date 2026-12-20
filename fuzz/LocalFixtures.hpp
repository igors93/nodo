#ifndef NODO_FUZZ_LOCAL_FIXTURES_HPP
#define NODO_FUZZ_LOCAL_FIXTURES_HPP

#include "config/ProtocolVersion.hpp"
#include "config/GenesisRegistry.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "node/NodeRuntime.hpp"
#include "node/TransactionAdmissionPolicy.hpp"
#include "crypto/Hash256.hpp"
#include "economics/MonetaryPolicy.hpp"
#include "node/NodeDataDirectory.hpp"
#include "storage/StorageSchemaVersion.hpp"

#include <filesystem>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>

namespace nodo::fuzz {

inline constexpr std::uint64_t kFastSnapshotHeight = 8;

inline economics::MonetaryPolicy reportPolicy() {
  return economics::MonetaryPolicy::localnetDefault(
      "nodo-localnet-1", utils::Amount::fromRawUnits(500000));
}

// Only file contents come from the corpus. The file-only APIs operate under
// an exclusively created test root with a valid, constant schema and manifest.
// No user paths or credentials are involved. Only the public localnet fixture is funded.
class LocalFiles {
public:
  LocalFiles() : directory(createRoot()), runtime(startRuntime()), pending(pendingTransfer()) {
    const auto manifest = node::NodeRuntimeManifest::fromRuntime(runtime, 1900000000, 1900000000);
    storage::StorageSchemaVersion::writeCurrentNodeDataDirectoryVersionFile(
        directory.rootPath());
    replace(directory.manifestPath(), manifest.toFileContents());
    std::filesystem::create_directories(directory.mempoolDirectoryPath());
  }

  LocalFiles(const LocalFiles &) = delete;
  LocalFiles &operator=(const LocalFiles &) = delete;

  ~LocalFiles() {
    std::error_code ec;
    std::filesystem::remove_all(directory.rootPath(), ec);
  }

  static void replace(const std::filesystem::path &path,
                      const std::string &bytes) {
    std::ofstream file;
    file.exceptions(std::ios::failbit | std::ios::badbit);
    file.open(path, std::ios::binary | std::ios::trunc);
#ifndef _WIN32
    using P = std::filesystem::perms;
    std::filesystem::permissions(path, P::owner_read | P::owner_write);
#endif
    file.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    file.close();
  }

  const node::NodeDataDirectoryConfig directory;
  const node::NodeRuntime runtime;
  const core::Transaction pending;

private:
  static node::NodeRuntime startRuntime() {
    const auto genesis = config::GenesisRegistry::get("localnet").genesis();
    const p2p::PeerInfo peer("fuzz", "127.0.0.1:9911", config::kProtocolVersion, 0, 1900000000);
    const auto start = node::NodeRuntimeFactory::startFromGenesis({genesis, peer, 16});
    if (!start.started()) throw std::runtime_error(start.reason());
    return start.runtime();
  }

  static core::Transaction pendingTransfer() {
    const auto user = crypto::KeyPair::createDeterministicEd25519KeyPair(
        config::GenesisRegistry::localnetUserKeySeed());
    const crypto::Ed25519SignatureProvider provider;
    return core::TransactionBuilder::buildSignedTransfer(
        {"fuzz-recipient", utils::Amount(1000), utils::Amount(10000), 1, 1900000001},
        crypto::Signer(user, provider), "nodo-localnet-1");
  }

  static std::filesystem::path createRoot() {
    std::random_device random;
    const auto path = std::filesystem::temp_directory_path() /
                      ("nodo-local-fuzz-" + std::to_string(random()) + "-" +
                       std::to_string(random()));
    if (!std::filesystem::create_directory(path)) {
      throw std::runtime_error("cannot reserve private fuzz directory");
    }
#ifndef _WIN32
    std::filesystem::permissions(path, std::filesystem::perms::owner_all);
#endif
    return path;
  }
};

} // namespace nodo::fuzz

#endif
