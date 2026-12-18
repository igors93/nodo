#ifndef NODO_SERIALIZATION_V1_SNAPSHOT_READER_HPP
#define NODO_SERIALIZATION_V1_SNAPSHOT_READER_HPP

#include "serialization/V1CanonicalCodec.hpp"

#include <cstddef>
#include <cstdint>
#include <set>
#include <utility>
#include <vector>

namespace nodo::serialization {

// Verifies the canonical page sequence of one finalized v1 state (ADR 0008).
// Pages take leaves in key order and close when the next leaf would pass the
// byte limit, so honest servers return the same page for the same index. The
// reader keeps one key, not the state, whatever the size of the state.
class V1SnapshotReader {
public:
  using Codec = V1CanonicalCodec;

  // The caller authenticates the header first, for example with a CHECKPOINT.
  explicit V1SnapshotReader(Codec::Header header)
      : m_header(std::move(header)) {}

  // Accepts only the next page. A rejected page leaves the reader unchanged.
  bool add(const Codec::StateSnapshot &page);

  // True once every leaf that the state root counts has been read.
  bool complete() const {
    return m_leafCount != 0 && m_nextIndex == m_leafCount;
  }

  // Reference producer. Throws if the leaves do not match the state root.
  static std::vector<Codec::StateSnapshot>
  paginate(const Codec::Header &header,
           const std::vector<Codec::StateLeaf> &leaves);

private:
  Codec::Header m_header;
  std::uint32_t m_leafCount = 0;
  std::uint32_t m_nextIndex = 0;
  std::size_t m_pageBytes = 0;
  std::pair<std::uint8_t, std::vector<unsigned char>> m_lastKey;
  // A consensus key cannot back two validators on different pages either.
  std::set<Codec::PublicKeyBytes> m_validatorKeys;
};

} // namespace nodo::serialization

#endif
