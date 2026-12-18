#include "storage/SlashingEvidenceStore.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"
#include "storage/AtomicFile.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <stdexcept>

namespace nodo::storage {

namespace {

constexpr const char *EVIDENCE_FILE_EXTENSION = ".evidence";

bool isEvidenceFile(const std::filesystem::directory_entry &entry) {
  std::error_code statusError;
  const std::filesystem::file_status status = entry.symlink_status(statusError);
  return !statusError && std::filesystem::is_regular_file(status) &&
         entry.path().extension() == EVIDENCE_FILE_EXTENSION;
}

std::size_t evidenceFileCount(const std::filesystem::path &evidenceDirectory) {
  if (!std::filesystem::exists(evidenceDirectory)) {
    return 0;
  }

  std::size_t count = 0;

  for (const auto &entry :
       std::filesystem::directory_iterator(evidenceDirectory)) {
    if (isEvidenceFile(entry)) {
      ++count;
    }
  }

  return count;
}

bool isDoubleVoteEncoding(const std::string &encoded) {
  return serialization::isObject(
      serialization::ObjectKind::DOUBLE_VOTE_EVIDENCE, encoded);
}

bool isProposerEquivocationEncoding(const std::string &encoded) {
  return serialization::isObject(
      serialization::ObjectKind::PROPOSER_EQUIVOCATION_EVIDENCE, encoded);
}

std::string readEvidencePrefix(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::binary);
  std::array<char, 8> prefix{};
  if (!input.read(prefix.data(), prefix.size())) {
    throw std::runtime_error("Stored slashing evidence has an incomplete prefix.");
  }
  return std::string(prefix.data(), prefix.size());
}

// File names are the canonical hex of the evidence ID; any other is refused.
crypto::Hash256 evidenceIdOf(const std::filesystem::path &path) {
  return crypto::Hash256::parseHex(path.stem().string(), "evidence file name");
}

} // namespace

SlashingEvidenceStore::SlashingEvidenceStore(
    std::filesystem::path evidenceDirectory)
    : m_evidenceDirectory(std::move(evidenceDirectory)) {}

const std::filesystem::path &SlashingEvidenceStore::evidenceDirectory() const {
  return m_evidenceDirectory;
}

void SlashingEvidenceStore::persist(
    const consensus::DoubleVoteEvidence &evidence) {
  const consensus::SlashingEvidenceValidationResult validation =
      consensus::SlashingEvidenceVerifier::validateDoubleVoteStructure(
          evidence);
  if (!validation.accepted()) {
    throw std::invalid_argument("Cannot persist invalid double-vote evidence.");
  }

  const std::string encoded = evidence.encode();
  if (encoded.size() >
      core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES) {
    throw std::length_error(
        "Double-vote evidence exceeds its persistence limit.");
  }

  const crypto::Hash256 evidenceId = evidence.evidenceId();
  if (contains(evidenceId)) {
    const consensus::DoubleVoteEvidence existing = load(evidenceId);
    if (existing.encode() != encoded) {
      throw std::runtime_error(
          "Stored slashing evidence conflicts with the same evidence id.");
    }
    return;
  }

  std::filesystem::create_directories(m_evidenceDirectory);

  AtomicFile::writeTextFile(pathForEvidenceId(evidenceId), encoded);
}

void SlashingEvidenceStore::persist(
    const consensus::ProposerEquivocationEvidence &evidence) {
  static_assert(consensus::ProposerEquivocationEvidence::kEncodedBytes <=
                core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES);
  const consensus::SlashingEvidenceValidationResult validation = consensus::
      SlashingEvidenceVerifier::validateProposerEquivocationStructure(evidence);
  if (!validation.accepted()) {
    throw std::invalid_argument(
        "Cannot persist invalid proposer-equivocation evidence.");
  }

  const std::string encoded = evidence.encode();

  const crypto::Hash256 evidenceId = evidence.evidenceId();
  if (contains(evidenceId)) {
    const std::string existing =
        AtomicFile::readTextFile(pathForEvidenceId(evidenceId));
    if (existing != encoded) {
      throw std::runtime_error(
          "Stored slashing evidence conflicts with the same evidence id.");
    }
    return;
  }

  std::filesystem::create_directories(m_evidenceDirectory);

  AtomicFile::writeTextFile(pathForEvidenceId(evidenceId), encoded);
}

bool SlashingEvidenceStore::contains(const crypto::Hash256& evidenceId) const {
  std::error_code statusError;
  const std::filesystem::file_status status = std::filesystem::symlink_status(
      pathForEvidenceId(evidenceId), statusError);
  return !statusError && std::filesystem::is_regular_file(status);
}

consensus::DoubleVoteEvidence
SlashingEvidenceStore::load(const crypto::Hash256& evidenceId) const {
  if (!contains(evidenceId)) {
    throw std::invalid_argument("Slashing evidence record was not found.");
  }

  const std::filesystem::path path = pathForEvidenceId(evidenceId);
  std::error_code sizeError;
  const std::uintmax_t fileSize = std::filesystem::file_size(path, sizeError);
  if (sizeError || fileSize == 0 ||
      fileSize > core::ProtocolLimits::MAX_SLASHING_EVIDENCE_GOSSIP_BYTES) {
    throw std::runtime_error("Stored slashing evidence has an invalid size.");
  }

  const std::string encoded = AtomicFile::readTextFile(path);

  consensus::DoubleVoteEvidence evidence =
      consensus::DoubleVoteEvidence::decode(encoded);

  if (evidence.evidenceId() != evidenceId) {
    throw std::runtime_error(
        "Slashing evidence file name does not match stored evidence id.");
  }

  return evidence;
}

consensus::ProposerEquivocationEvidence
SlashingEvidenceStore::loadProposerEquivocation(
    const crypto::Hash256& evidenceId) const {
  if (!contains(evidenceId)) {
    throw std::invalid_argument("Slashing evidence record was not found.");
  }

  const std::filesystem::path path = pathForEvidenceId(evidenceId);
  std::error_code sizeError;
  const std::uintmax_t fileSize = std::filesystem::file_size(path, sizeError);
  if (sizeError || fileSize != consensus::ProposerEquivocationEvidence::kEncodedBytes) {
    throw std::runtime_error("Stored slashing evidence has an invalid size.");
  }

  const std::string encoded = AtomicFile::readTextFile(path);

  consensus::ProposerEquivocationEvidence evidence =
      consensus::ProposerEquivocationEvidence::decode(encoded);

  if (evidence.evidenceId() != evidenceId) {
    throw std::runtime_error(
        "Slashing evidence file name does not match stored evidence id.");
  }

  return evidence;
}

std::vector<consensus::DoubleVoteEvidence>
SlashingEvidenceStore::loadAll() const {
  std::vector<consensus::DoubleVoteEvidence> evidence;

  if (!std::filesystem::exists(m_evidenceDirectory)) {
    return evidence;
  }

  const std::size_t fileCount = evidenceFileCount(m_evidenceDirectory);
  if (fileCount > core::ProtocolLimits::MAX_PENDING_SLASHING_EVIDENCE) {
    throw std::length_error(
        "Stored slashing evidence pool exceeds its protocol limit.");
  }
  evidence.reserve(fileCount);

  for (const auto &entry :
       std::filesystem::directory_iterator(m_evidenceDirectory)) {
    if (!isEvidenceFile(entry)) {
      continue;
    }

    const std::string encoded = readEvidencePrefix(entry.path());
    if (isDoubleVoteEncoding(encoded)) {
      evidence.push_back(load(evidenceIdOf(entry.path())));
    } else if (!isProposerEquivocationEncoding(encoded)) {
      throw std::runtime_error(
          "Stored slashing evidence has an unknown encoding.");
    }
  }

  std::sort(evidence.begin(), evidence.end(),
            [](const auto &left, const auto &right) {
              return left.evidenceId() < right.evidenceId();
            });

  return evidence;
}

std::vector<consensus::ProposerEquivocationEvidence>
SlashingEvidenceStore::loadAllProposerEquivocation() const {
  std::vector<consensus::ProposerEquivocationEvidence> evidence;

  if (!std::filesystem::exists(m_evidenceDirectory)) {
    return evidence;
  }

  const std::size_t fileCount = evidenceFileCount(m_evidenceDirectory);
  if (fileCount > core::ProtocolLimits::MAX_PENDING_SLASHING_EVIDENCE) {
    throw std::length_error(
        "Stored slashing evidence pool exceeds its protocol limit.");
  }
  evidence.reserve(fileCount);

  for (const auto &entry :
       std::filesystem::directory_iterator(m_evidenceDirectory)) {
    if (!isEvidenceFile(entry)) {
      continue;
    }
    const std::string encoded = readEvidencePrefix(entry.path());
    if (isProposerEquivocationEncoding(encoded)) {
      evidence.push_back(
          loadProposerEquivocation(evidenceIdOf(entry.path())));
    } else if (!isDoubleVoteEncoding(encoded)) {
      throw std::runtime_error(
          "Stored slashing evidence has an unknown encoding.");
    }
  }

  std::sort(evidence.begin(), evidence.end(),
            [](const auto &left, const auto &right) {
              return left.evidenceId() < right.evidenceId();
            });

  return evidence;
}

bool SlashingEvidenceStore::erase(const crypto::Hash256& evidenceId) {
  std::error_code existsError;
  const std::filesystem::path path = pathForEvidenceId(evidenceId);
  const bool exists = std::filesystem::exists(path, existsError);
  if (existsError) {
    return false;
  }
  if (!exists) {
    return true;
  }

  std::error_code removeError;
  const bool removed = std::filesystem::remove(path, removeError);
  return removed && !removeError;
}

std::size_t SlashingEvidenceStore::count() const {
  return evidenceFileCount(m_evidenceDirectory);
}

std::filesystem::path SlashingEvidenceStore::pathForEvidenceId(
    const crypto::Hash256 &evidenceId) const {
  return m_evidenceDirectory / (evidenceId.toHex() + EVIDENCE_FILE_EXTENSION);
}

} // namespace nodo::storage
