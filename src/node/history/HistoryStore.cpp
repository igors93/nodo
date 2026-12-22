#include "node/history/HistoryStore.hpp"

#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

constexpr std::uint64_t kMaxSegmentCommitmentBytes = 4096;

std::vector<unsigned char> toBytes(const std::string &text) {
  return std::vector<unsigned char>(text.begin(), text.end());
}

std::string toText(const std::vector<unsigned char> &bytes) {
  return std::string(bytes.begin(), bytes.end());
}

// Reads a regular, non-symlink file no larger than maxBytes. Returns nullopt
// when the file does not exist.
std::optional<std::vector<unsigned char>>
readBoundedFile(const std::filesystem::path &path, std::uint64_t maxBytes) {
  const auto status = std::filesystem::symlink_status(path);
  if (status.type() == std::filesystem::file_type::not_found) {
    return std::nullopt;
  }
  if (status.type() != std::filesystem::file_type::regular) {
    throw std::runtime_error("History path is not a regular file: " +
                             path.string());
  }
  const std::uintmax_t size = std::filesystem::file_size(path);
  if (size == 0 || size > maxBytes) {
    throw std::runtime_error("History file size is out of range: " +
                             path.string());
  }
  return toBytes(storage::AtomicFile::readTextFile(path));
}

std::vector<std::uint64_t> listNumbered(const std::filesystem::path &directory,
                                        const std::string &extension) {
  std::vector<std::uint64_t> numbers;
  const auto status = std::filesystem::symlink_status(directory);
  if (status.type() == std::filesystem::file_type::not_found) return numbers;
  if (!std::filesystem::is_directory(status))
    throw std::runtime_error("Invalid history directory: " + directory.string());
  for (const auto &entry : std::filesystem::directory_iterator(directory)) {
    const auto number =
        HistoryStore::parseNumberedFileName(entry.path(), extension);
    if (number) {
      if (!std::filesystem::is_regular_file(entry.symlink_status()))
        throw std::runtime_error("Invalid history entry: " + entry.path().string());
      numbers.push_back(*number);
    }
  }
  std::sort(numbers.begin(), numbers.end());
  return numbers;
}

HistoryWriteResult result(HistoryWriteStatus status, std::string reason = "") {
  return HistoryWriteResult{status, std::move(reason)};
}

HistoryWriteResult writeOnce(const std::filesystem::path &path,
                             const std::vector<unsigned char> &bytes,
                             std::uint64_t maxBytes) {
  try {
    const auto existing = readBoundedFile(path, maxBytes);
    if (existing) {
      return *existing == bytes
                 ? result(HistoryWriteStatus::ALREADY_PRESENT)
                 : result(HistoryWriteStatus::CONFLICT,
                          "a different object already exists at " +
                              path.filename().string());
    }
    // AtomicFile also persists each new directory entry before publishing
    // the file. Creating the entire subtree here would skip those barriers.
    storage::AtomicFile::writeTextFile(path, toText(bytes));
    return result(HistoryWriteStatus::WRITTEN);
  } catch (const std::exception &error) {
    return result(HistoryWriteStatus::IO_ERROR, error.what());
  }
}

} // namespace

std::string historyWriteStatusToString(HistoryWriteStatus status) {
  switch (status) {
  case HistoryWriteStatus::WRITTEN:
    return "WRITTEN";
  case HistoryWriteStatus::ALREADY_PRESENT:
    return "ALREADY_PRESENT";
  case HistoryWriteStatus::CONFLICT:
    return "CONFLICT";
  case HistoryWriteStatus::IO_ERROR:
    return "IO_ERROR";
  }
  return "IO_ERROR";
}

HistoryStore::HistoryStore(NodeDataDirectoryConfig directory)
    : m_directory(std::move(directory)) {}

const NodeDataDirectoryConfig &HistoryStore::directory() const {
  return m_directory;
}

std::filesystem::path HistoryStore::checkpointPath(std::uint64_t height) const {
  return m_directory.checkpointsDirectoryPath() /
         (std::to_string(height) + ".checkpoint");
}

std::filesystem::path HistoryStore::snapshotPath(std::uint64_t height) const {
  return m_directory.checkpointSnapshotsDirectoryPath() /
         (std::to_string(height) + ".snapshot");
}

std::filesystem::path
HistoryStore::segmentCommitmentPath(std::uint64_t segmentIndex) const {
  return m_directory.archiveCommitmentsDirectoryPath() /
         (std::to_string(segmentIndex) + ".segment");
}

HistoryWriteResult
HistoryStore::saveCheckpoint(const FinalizedStateCheckpoint &checkpoint) const {
  if (!checkpoint.isStructurallyValid()) {
    return result(HistoryWriteStatus::IO_ERROR,
                  "refusing to store a structurally invalid checkpoint");
  }
  try {
    const std::optional<FinalizedStateCheckpoint> existing =
        loadCheckpoint(checkpoint.height());
    if (existing) {
      if (existing->checkpointId() == checkpoint.checkpointId()) {
        // Another valid vote subset for the same block; keep the first.
        return result(HistoryWriteStatus::ALREADY_PRESENT);
      }
      const std::filesystem::path evidence =
          m_directory.checkpointConflictsDirectoryPath() /
          (std::to_string(checkpoint.height()) + "-" +
           checkpoint.checkpointId().toHex() + ".checkpoint");
      const std::vector<unsigned char> encoded = checkpoint.encode();
      storage::AtomicFile::writeTextFile(evidence, toText(encoded));
      return result(HistoryWriteStatus::CONFLICT,
                    "conflicting checkpoint at height " +
                        std::to_string(checkpoint.height()) +
                        " preserved for investigation");
    }
  } catch (const std::exception &error) {
    return result(HistoryWriteStatus::IO_ERROR, error.what());
  }
  return writeOnce(checkpointPath(checkpoint.height()), checkpoint.encode(),
                   FinalizedStateCheckpoint::kMaxEncodedBytes);
}

std::optional<FinalizedStateCheckpoint>
HistoryStore::loadCheckpoint(std::uint64_t height) const {
  const auto bytes = readBoundedFile(checkpointPath(height),
                                     FinalizedStateCheckpoint::kMaxEncodedBytes);
  if (!bytes) {
    return std::nullopt;
  }
  FinalizedStateCheckpoint checkpoint = FinalizedStateCheckpoint::decode(*bytes);
  if (checkpoint.height() != height) {
    throw std::runtime_error("Checkpoint file name does not match its height.");
  }
  return checkpoint;
}

std::vector<std::uint64_t> HistoryStore::checkpointHeights() const {
  return listNumbered(m_directory.checkpointsDirectoryPath(), ".checkpoint");
}

std::optional<FinalizedStateCheckpoint> HistoryStore::latestCheckpoint() const {
  // Checkpoint records are permanent. Finding the tip must not allocate
  // an inventory of all records every time a normal node prunes a snapshot.
  const auto directory = m_directory.checkpointsDirectoryPath();
  if (!std::filesystem::is_directory(directory)) return std::nullopt;
  std::optional<std::uint64_t> latest;
  for (const auto &entry : std::filesystem::directory_iterator(directory)) {
    const auto height = parseNumberedFileName(entry.path(), ".checkpoint");
    if (!height || (latest && *height <= *latest) || entry.is_symlink() ||
        !entry.is_regular_file()) continue;
    latest = *height;
  }
  if (!latest) return std::nullopt;
  return loadCheckpoint(*latest);
}

std::size_t HistoryStore::conflictCount() const {
  std::size_t count = 0;
  const auto directory = m_directory.checkpointConflictsDirectoryPath();
  const auto status = std::filesystem::symlink_status(directory);
  if (status.type() == std::filesystem::file_type::not_found) return 0;
  if (!std::filesystem::is_directory(status))
    throw std::runtime_error("Invalid checkpoint conflict directory.");
  for (const auto &entry : std::filesystem::directory_iterator(directory)) {
    if (entry.path().extension() != ".checkpoint") continue;
    if (!std::filesystem::is_regular_file(entry.symlink_status()))
      throw std::runtime_error("Invalid checkpoint conflict record.");
    ++count;
  }
  return count;
}

std::optional<FullProtocolStateSnapshot>
HistoryStore::loadSnapshot(std::uint64_t height, std::uint64_t maxBytes) const {
  const auto bytes = loadSnapshotBytes(height, maxBytes);
  if (!bytes) {
    return std::nullopt;
  }
  FullProtocolStateSnapshot snapshot =
      FullProtocolStateSnapshot::decode(*bytes, maxBytes);
  if (snapshot.height() != height) {
    throw std::runtime_error("Snapshot file name does not match its height.");
  }
  return snapshot;
}

std::vector<std::uint64_t> HistoryStore::snapshotHeights() const {
  return listNumbered(m_directory.checkpointSnapshotsDirectoryPath(),
                      ".snapshot");
}

HistoryWriteResult HistoryStore::saveSegmentCommitment(
    const archive::ArchiveSegmentCommitment &commitment) const {
  if (!commitment.isValid()) {
    return result(HistoryWriteStatus::IO_ERROR,
                  "refusing to store an invalid segment commitment");
  }
  return writeOnce(segmentCommitmentPath(commitment.segmentIndex()),
                   commitment.encode(), kMaxSegmentCommitmentBytes);
}

std::optional<archive::ArchiveSegmentCommitment>
HistoryStore::loadSegmentCommitment(std::uint64_t segmentIndex) const {
  const auto bytes = readBoundedFile(segmentCommitmentPath(segmentIndex),
                                     kMaxSegmentCommitmentBytes);
  if (!bytes) {
    return std::nullopt;
  }
  archive::ArchiveSegmentCommitment commitment =
      archive::ArchiveSegmentCommitment::decode(*bytes);
  if (commitment.segmentIndex() != segmentIndex) {
    throw std::runtime_error("Segment commitment file name does not match.");
  }
  return commitment;
}

std::optional<std::vector<archive::ArchiveSegmentCommitment>>
HistoryStore::loadSegmentCommitments(std::uint64_t count) const {
  std::vector<archive::ArchiveSegmentCommitment> commitments;
  commitments.reserve(static_cast<std::size_t>(count));
  try {
    for (std::uint64_t index = 0; index < count; ++index) {
      auto commitment = loadSegmentCommitment(index);
      if (!commitment) {
        return std::nullopt;
      }
      commitments.push_back(std::move(*commitment));
    }
  } catch (const std::exception &) {
    return std::nullopt;
  }
  if (!archive::ArchiveIndex::isContiguous(commitments)) {
    return std::nullopt;
  }
  return commitments;
}

std::uint64_t HistoryStore::contiguousSegmentCommitmentCount() const {
  const std::vector<std::uint64_t> indices =
      listNumbered(m_directory.archiveCommitmentsDirectoryPath(), ".segment");
  std::uint64_t count = 0;
  for (const std::uint64_t index : indices) {
    if (index != count) {
      break;
    }
    ++count;
  }
  return count;
}

std::optional<LocalArchiveRange> HistoryStore::localArchive(
    const NodeRuntimeManifest &manifest,
    const std::function<void(const archive::ArchiveSegmentCommitment &)> &visit) const {
  const auto params = config::HistoryParameters::forNetwork(manifest.networkName());
  const auto base = manifest.checkpointHeight();
  LocalArchiveRange range{params.sealedSegmentCount(base)};
  const auto last = latestCheckpoint();
  if (!last || last->height() <= base) return range;
  const auto &fields = last->fields();
  const auto end = params.sealedSegmentCount(last->height());
  if (last->height() > manifest.latestBlockHeight() || !params.isCheckpointHeight(last->height()) ||
      fields.chainId != manifest.chainId() || fields.genesisConfigId != manifest.genesisConfigId() ||
      fields.historyParametersId != params.deterministicId() || fields.archiveSealedSegmentCount != end ||
      (last->height() == manifest.latestBlockHeight() && fields.blockHash != manifest.latestBlockHash()))
    return std::nullopt;
  // New segment files precede checkpoint publication. Never expose a
  // partial extension or assign local ordinals to a suffix.
  for (auto index = range.firstIndex; index < end; ++index) {
    const auto segment = loadSegmentCommitment(index);
    if (!segment || segment->chainId() != manifest.chainId() ||
        !segment->matchesParameters(params) ||
        (index + 1 == end && segment->lastBlockHash() != fields.blockHash) ||
        segment->totalBytes() > std::numeric_limits<std::uint64_t>::max() - range.bytes)
      return std::nullopt;
    ++range.count;
    range.bytes += segment->totalBytes();
    if (visit) visit(*segment);
  }
  return range;
}

std::optional<std::uint64_t>
HistoryStore::parseNumberedFileName(const std::filesystem::path &path,
                                    const std::string &extension) {
  if (path.extension() != extension) {
    return std::nullopt;
  }
  const std::string stem = path.stem().string();
  if (stem.empty() || stem.size() > 20 ||
      stem.find_first_not_of("0123456789") != std::string::npos ||
      (stem.size() > 1 && stem.front() == '0')) {
    return std::nullopt;
  }
  try {
    std::size_t used = 0;
    const unsigned long long value = std::stoull(stem, &used);
    if (used != stem.size()) {
      return std::nullopt;
    }
    return static_cast<std::uint64_t>(value);
  } catch (const std::exception &) {
    return std::nullopt;
  }
}

} // namespace nodo::node
