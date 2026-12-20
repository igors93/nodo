#include "node/FastSyncSnapshotStore.hpp"

#include "node/NodePruningManifest.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace nodo::node {

namespace {

bool parseU64Strict(const std::string &value, std::uint64_t &out) {
  if (value.empty()) {
    return false;
  }
  for (const char c : value) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  try {
    std::size_t used = 0;
    const unsigned long long parsed = std::stoull(value, &used);
    if (used != value.size()) {
      return false;
    }
    out = static_cast<std::uint64_t>(parsed);
    return true;
  } catch (...) {
    return false;
  }
}

// A migrated node still validates the boundary named by the V1 manifest
// on every restart. Standalone caches have no associated runtime manifest.
std::uint64_t protectedBoundary(const std::filesystem::path &directory,
                                const FastSyncSnapshot &snapshot,
                                const crypto::Hash256 &digest) {
  namespace fs = std::filesystem;
  auto cache = fs::absolute(directory).lexically_normal();
  if (!cache.has_filename()) cache = cache.parent_path();
  const NodeDataDirectoryConfig config(cache.parent_path().parent_path());
  if (cache != config.fastSyncSnapshotsDirectoryPath()) return 0;

  const auto path = config.pruningManifestPath();
  const auto status = fs::symlink_status(path);
  if (!fs::exists(status)) return 0;
  if (!fs::is_regular_file(status))
    throw std::runtime_error("Unsafe legacy pruning manifest.");
  const auto manifest = NodePruningManifest::fromFileContents(
      storage::AtomicFile::readTextFile(path));
  if (manifest.isArchive()) return 0;
  if (snapshot.genesisConfigId() != manifest.genesisConfigId() ||
      snapshot.chainId() != manifest.chainId() ||
      (snapshot.blockHeight() == manifest.snapshotBoundaryHeight() &&
       digest != manifest.snapshotBoundaryDigest()))
    throw std::runtime_error("Snapshot conflicts with legacy pruning boundary.");
  return manifest.snapshotBoundaryHeight();
}

} // namespace

FastSyncSnapshotStore::FastSyncSnapshotStore(
    std::filesystem::path directoryPath)
    : m_directoryPath(std::move(directoryPath)) {}

const std::filesystem::path &FastSyncSnapshotStore::directoryPath() const {
  return m_directoryPath;
}

std::filesystem::path
FastSyncSnapshotStore::snapshotPath(std::uint64_t height) const {
  return m_directoryPath / (std::to_string(height) + ".fastsnap");
}

std::filesystem::path FastSyncSnapshotStore::latestPointerPath() const {
  return m_directoryPath / "latest";
}

bool FastSyncSnapshotStore::save(const FastSyncSnapshot &snapshot) const {
  if (!snapshot.isValid()) {
    return false;
  }
  try {
    // digest || object: the digest detects a damaged file.
    auto bytes = snapshot.encode();
    const auto digest = crypto::taggedHash("SNAPSHOT", bytes);
    const auto boundary = protectedBoundary(m_directoryPath, snapshot, digest);
    bytes.insert(0, digest.toBytes());
    storage::AtomicFile::writeTextFile(snapshotPath(snapshot.blockHeight()), bytes);
    storage::AtomicFile::writeTextFile(
        latestPointerPath(), std::to_string(snapshot.blockHeight()) + "\n");
    pruneSupersededSnapshots(snapshot.blockHeight(), boundary);
    return true;
  } catch (...) {
    return false;
  }
}

void FastSyncSnapshotStore::pruneSupersededSnapshots(
    std::uint64_t keptHeight, std::uint64_t boundary) const {
  // Outside the V1 boundary this derived cache retains the latest write
  // and the highest available snapshot, even for out-of-order imports.
  std::vector<std::uint64_t> heights;
  for (const auto &entry :
       std::filesystem::directory_iterator(m_directoryPath)) {
    std::uint64_t height = 0;
    if (entry.is_regular_file() && !entry.is_symlink() &&
        entry.path().extension() == ".fastsnap" &&
        parseU64Strict(entry.path().stem().string(), height) &&
        std::to_string(height) == entry.path().stem().string()) {
      heights.push_back(height);
    }
  }
  if (heights.empty()) {
    return;
  }
  const std::uint64_t newest =
      *std::max_element(heights.begin(), heights.end());
  for (const std::uint64_t height : heights) {
    if (height != boundary && height != keptHeight && height != newest) {
      storage::AtomicFile::removeDurable(snapshotPath(height));
    }
  }
}

std::optional<FastSyncSnapshot>
FastSyncSnapshotStore::load(std::uint64_t height) const {
  const std::filesystem::path path = snapshotPath(height);
  if (height == 0 || !std::filesystem::exists(path)) {
    return std::nullopt;
  }
  try {
    const std::string contents = storage::AtomicFile::readTextFile(path);
    if (contents.size() <= crypto::Hash256::SIZE) {
      return std::nullopt;
    }
    FastSyncSnapshot snapshot = FastSyncSnapshot::decode(
        std::string_view(contents).substr(crypto::Hash256::SIZE));
    if (snapshot.blockHeight() != height ||
        snapshot.digest().toBytes() !=
            contents.substr(0, crypto::Hash256::SIZE)) {
      return std::nullopt;
    }
    return snapshot;
  } catch (...) {
    return std::nullopt;
  }
}

std::optional<FastSyncSnapshot> FastSyncSnapshotStore::loadLatest() const {
  const std::uint64_t height = latestHeight();
  if (height == 0) {
    return std::nullopt;
  }
  return load(height);
}

bool FastSyncSnapshotStore::exists(std::uint64_t height) const {
  return height != 0 && std::filesystem::exists(snapshotPath(height));
}

std::uint64_t FastSyncSnapshotStore::latestHeight() const {
  if (!std::filesystem::exists(latestPointerPath())) {
    return 0;
  }
  try {
    std::string value = storage::AtomicFile::readTextFile(latestPointerPath());
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
      value.pop_back();
    }
    std::uint64_t parsed = 0;
    if (!parseU64Strict(value, parsed)) {
      return 0;
    }
    return parsed;
  } catch (...) {
    return 0;
  }
}

} // namespace nodo::node
