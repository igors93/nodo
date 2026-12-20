#include "core/BlockHeader.hpp"

#include "core/ProtocolLimits.hpp"
#include "core/BlockCapacity.hpp"
#include "serialization/ObjectCodec.hpp"

#include <stdexcept>

namespace nodo::core {

bool BlockHeader::isValid() const {
  if (resources != BlockResources{} &&
      (!height || !resources.baseFeePerUnit || !resources.resourceUnits ||
       resources.resourceUnits > BlockCapacity::limits.maxBlockUnits ||
       resources.feeBase > utils::Amount::MAX_RAW_UNITS)) return false;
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
  if (resources != BlockResources{}) {
    writer.writeUInt64(resources.baseFeePerUnit);
    writer.writeUInt64(resources.resourceUnits);
    writer.writeUInt64(resources.feeBase);
  }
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
  if (reader.remaining()) {
    header.resources = {reader.readUInt64(), reader.readUInt64(), reader.readUInt64()};
    if (!header.resources.baseFeePerUnit)
      throw std::invalid_argument("Zero metered block price.");
  }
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
