#ifndef NODO_TESTS_COMMON_RAW_LEDGER_RECORD_HPP
#define NODO_TESTS_COMMON_RAW_LEDGER_RECORD_HPP

#include "core/LedgerRecord.hpp"
#include "serialization/ObjectCodec.hpp"

#include <cstdint>
#include <string>

namespace nodo::test {

// A well-formed record that carries an arbitrary payload, as an attacker could
// send it: the payload is checked by type only after decoding.
inline core::LedgerRecord rawLedgerRecord(core::LedgerRecordType type,
                                          const crypto::Hash256 &sourceId,
                                          const std::string &payload,
                                          std::int64_t timestamp) {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::LEDGER_RECORD);
  writer.writeUInt8(static_cast<std::uint8_t>(static_cast<unsigned>(type) + 1U));
  writer.writeHash(sourceId);
  writer.writeInt64(timestamp);
  writer.writeString(payload);
  return core::LedgerRecord::decode(writer.byteString());
}

} // namespace nodo::test

#endif
