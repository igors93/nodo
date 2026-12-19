#ifndef NODO_NODE_FINALIZATION_JOURNAL_HPP
#define NODO_NODE_FINALIZATION_JOURNAL_HPP

#include "crypto/Hash256.hpp"
#include "serialization/KeyValueFileCodec.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace nodo::node {

// Recovery checks the target against the manifest before it needs transaction
// IDs. An unpublished commit never removes anything from the mempool.
class FinalizationJournal {
public:
  static FinalizationJournal fromFileContents(const std::string &contents);
  static std::string serialize(std::uint64_t height,
                               const crypto::Hash256 &blockHash,
                               const crypto::Hash256 &stateRoot,
                               const std::vector<crypto::Hash256> &ids);

  std::uint64_t targetHeight = 0;
  crypto::Hash256 targetHash;
  crypto::Hash256 targetStateRoot;
  std::vector<crypto::Hash256> transactionIds() const;

private:
  FinalizationJournal() = default;
  std::size_t m_transactionCount = 0;
  serialization::KeyValueFileDocument m_document;
};

} // namespace nodo::node

#endif
