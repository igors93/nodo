#include "core/BlockHeader.hpp"

#include "core/ProtocolLimits.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>

namespace nodo::core {

bool BlockHeader::isValid() const {
  return (height == 0) == parentId.isZero() && timestamp > 0 &&
         recordCount > 0 && recordCount <= ProtocolLimits::MAX_BLOCK_RECORDS &&
         !recordsRoot.isZero();
}

std::string BlockHeader::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::BLOCK_HEADER);
  writer.writeUInt64(height);
  writer.writeHash(parentId);
  writer.writeInt64(timestamp);
  writer.writeUInt32(recordCount);
  writer.writeHash(recordsRoot);
  serialization::writeOptionalHash(writer, stateRoot);
  serialization::writeOptionalHash(writer, receiptsRoot);
  return writer.byteString();
}

BlockHeader BlockHeader::decode(std::string_view bytes) {
  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::BLOCK_HEADER, bytes, 256);
  BlockHeader header;
  header.height = reader.readUInt64();
  header.parentId = reader.readHash();
  header.timestamp = reader.readInt64();
  header.recordCount = reader.readUInt32();
  header.recordsRoot = reader.readHash();
  header.stateRoot = serialization::readOptionalHash(reader);
  header.receiptsRoot = serialization::readOptionalHash(reader);
  reader.requireFullyConsumed();
  if (!header.isValid()) {
    throw std::invalid_argument("Encoded block header is invalid.");
  }
  return header;
}

crypto::Hash256 BlockHeader::blockId() const {
  return crypto::taggedHash("BLOCK", encode());
}

} // namespace nodo::core
