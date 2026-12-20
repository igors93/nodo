#pragma once

#include "node/PersistentMempoolStore.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "storage/AtomicFile.hpp"

namespace nodo::test {

// Simulate an existing pending file (including stale records after a crash).
// Only production admission may authorize a new transaction for persistence.
inline void seedPendingFile(const node::NodeDataDirectoryConfig &directory,
                            const core::Transaction &transaction, std::int64_t acceptedAt) {
  const auto path = node::PersistentMempoolStore::transactionFilePath(directory, transaction.id());
  const auto bytes = serialization::KeyValueFileCodec::serialize(
      "NODO_MEMPOOL_TRANSACTION_V4",
      {{"transactionId", transaction.id().toHex()},
       {"acceptedAt", std::to_string(acceptedAt)},
       {"transaction", serialization::KeyValueFileCodec::bytesText(transaction.encode())}});
  storage::AtomicFile::writeTextFile(path, bytes);
}

} // namespace nodo::test
