#include "node/history/ArchiveFrontier.hpp"

#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "serialization/V1MerkleTree.hpp"

#include <bit>
#include <stdexcept>

namespace nodo::node {
namespace {
using Tree = serialization::V1MerkleTree;
using Hash = crypto::Hash256;
constexpr auto kind = archive::ArchiveIndex::LEAF_KIND;

Hash combine(const Hash &left, const Hash &right) {
  serialization::CanonicalWriter writer;
  writer.writeHash(left);
  writer.writeHash(right);
  return Hash(serialization::V1EncodingPrimitives::hash("MERKLE-NODE/archive-index", writer.bytes()));
}
} // namespace

void ArchiveFrontier::append(const archive::ArchiveSegmentCommitment &segment) {
  if (!segment.isValid() || segment.segmentIndex() != m_count || m_count >= Tree::maxLeaves(kind))
    throw std::invalid_argument("Non-contiguous or oversized archive index.");
  Hash digest(Tree::leafHash(kind, m_count, segment.encode()));
  auto keep = m_peaks.size();
  for (auto n = m_count; n & 1U; n >>= 1U)
    digest = combine(m_peaks.at(--keep), digest);
  m_peaks.resize(keep);
  m_peaks.push_back(digest);
  ++m_count;
}

Hash ArchiveFrontier::root() const {
  if (!m_count) return archive::ArchiveIndex::root({});
  auto digest = m_peaks.back();
  for (auto i = m_peaks.size() - 1; i > 0; --i)
    digest = combine(m_peaks[i - 1], digest);
  serialization::CanonicalWriter writer;
  writer.writeUInt32(static_cast<std::uint32_t>(m_count));
  writer.writeHash(digest);
  return Hash(serialization::V1EncodingPrimitives::hash("MERKLE-ROOT/archive-index", writer.bytes()));
}

std::string ArchiveFrontier::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_count);
  for (const auto &peak : m_peaks) writer.writeHash(peak);
  return writer.byteString();
}

ArchiveFrontier ArchiveFrontier::decode(std::string_view bytes) {
  if (bytes.size() > kMaxBytes) throw std::invalid_argument("Oversized archive frontier.");
  serialization::CanonicalReader reader{std::string(bytes)};
  ArchiveFrontier result;
  result.m_count = reader.readUInt64();
  if (result.m_count > Tree::maxLeaves(kind))
    throw std::invalid_argument("Archive frontier exceeds the canonical list limit.");
  for (auto n = std::popcount(result.m_count); n > 0; --n)
    result.m_peaks.push_back(reader.readHash());
  reader.requireFullyConsumed();
  return result;
}
} // namespace nodo::node
