#include "archive/ArchiveAssignment.hpp"

#include "crypto/Hash256.hpp"
#include "serialization/CanonicalWriter.hpp"

#include <set>
#include <stdexcept>

namespace nodo::archive {

namespace {

crypto::Hash256 rank(std::uint64_t segmentIndex, std::uint32_t replica,
                 const crypto::Hash256 &assignmentKey) {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(segmentIndex);
  writer.writeUInt32(replica);
  writer.writeHash(assignmentKey);
  return crypto::taggedHash("ARCHIVE/ASSIGN", writer.bytes());
}

} // namespace

ArchiveAssignmentCursor::ArchiveAssignmentCursor(
    const config::HistoryParameters &parameters,
    const ArchiveProviderRegistry &registry)
    : m_chainId(registry.chainId()), m_replicationTarget(parameters.archiveReplicationTarget()) {
  if (!parameters.isValid()) throw std::invalid_argument("Invalid archive parameters.");
  for (const auto *provider : registry.activeProviders()) {
    const auto &fields = provider->registration.fields();
    m_providers.push_back({fields.providerId, fields.operatorId, provider->assignmentKey,
                           fields.declaredCapacityBytes, provider->registration.maxSlots(parameters)});
  }
}

std::vector<ArchiveSlot> ArchiveAssignmentCursor::next(const ArchiveSegmentCommitment &segment) {
  if (!segment.isValid() || segment.segmentIndex() != m_next ||
      (!m_chainId.empty() && segment.chainId() != m_chainId)) {
    throw std::invalid_argument("Assignment needs contiguous sealed segments of one chain.");
  }
  if (m_chainId.empty()) m_chainId = segment.chainId();
  std::set<std::string> operators;
  std::vector<ArchiveSlot> slots;
  for (std::uint32_t replica = 0; replica < m_replicationTarget; ++replica) {
    Candidate *best = nullptr;
    crypto::Hash256 bestRank;
    for (auto &provider : m_providers) {
      if (!provider.remainingSlots || provider.remainingBytes < segment.totalBytes() ||
          operators.contains(provider.operatorId))
        continue;
      const auto score = rank(m_next, replica, provider.assignmentKey);
      if (!best || score < bestRank || (score == bestRank && provider.providerId < best->providerId)) {
        best = &provider;
        bestRank = score;
      }
    }
    if (!best) break;
    best->remainingBytes -= segment.totalBytes();
    --best->remainingSlots;
    operators.insert(best->operatorId);
    slots.push_back({m_next, replica, best->providerId});
  }
  ++m_next;
  return slots;
}

std::vector<ArchiveSlot> ArchiveAssignmentPlanner::plan(
    const config::HistoryParameters &parameters,
    const std::vector<ArchiveSegmentCommitment> &segments,
    const ArchiveProviderRegistry &registry) {
  ArchiveAssignmentCursor cursor(parameters, registry);
  std::vector<ArchiveSlot> slots;
  for (const auto &segment : segments) {
    const auto batch = cursor.next(segment);
    slots.insert(slots.end(), batch.begin(), batch.end());
  }
  return slots;
}

std::vector<ArchiveSlot>
ArchiveAssignmentPlanner::slotsFor(const std::vector<ArchiveSlot> &slots,
                                   const std::string &providerId) {
  std::vector<ArchiveSlot> mine;
  for (const ArchiveSlot &slot : slots) {
    if (slot.providerId == providerId) {
      mine.push_back(slot);
    }
  }
  return mine;
}

} // namespace nodo::archive
