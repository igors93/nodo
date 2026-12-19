#ifndef NODO_FUZZ_LOCAL_FIXTURES_HPP
#define NODO_FUZZ_LOCAL_FIXTURES_HPP

#include "config/ProtocolVersion.hpp"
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
// No user paths, real node directory, password or signer are involved.
class LocalFiles {
public:
  LocalFiles() : directory(createRoot()) {
    const auto hash = crypto::sha256("fuzz-local");
    const node::NodeRuntimeManifest manifest(
        "nodo-localnet-1", "nodo-localnet", config::kProtocolVersion, hash, 0,
        hash, hash, 1, 0, 1900000000, 1900000000);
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

private:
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
