#pragma once

#include "crypto/Hash256.hpp"
#include "serialization/CanonicalWriter.hpp"

namespace nodo::core {

// Development ledger output identity. Keep pending change dependencies
// on the same encoding and output position as committed lot creation.
inline crypto::Hash256 monetaryOutputId(const crypto::Hash256 &origin, std::uint32_t slot) {
  serialization::CanonicalWriter writer;
  writer.writeHash(origin);
  writer.writeUInt32(slot);
  return crypto::taggedHash("LOT", writer.byteString());
}

inline crypto::Hash256 changeLotId(const crypto::Hash256 &transaction) {
  return monetaryOutputId(transaction, 1);
}

} // namespace nodo::core
