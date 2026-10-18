#include "serialization/ProtocolMessageCodec.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                        std::size_t size) {
  if (size > 65536) return 0;
  std::vector<unsigned char> bytes(data, data + size);
  try {
    (void)nodo::serialization::ProtocolMessageCodec::decodeNetworkEnvelope(bytes);
  } catch (const std::exception &) {
    // Malformed input is expected; memory errors and crashes are not.
  }
  try {
    const auto top = nodo::serialization::V1CanonicalCodec::decodeTopLevel(bytes);
    (void)nodo::serialization::V1CanonicalCodec::encodeTopLevel(top);
  } catch (const std::exception &) {
  }
  try {
    (void)nodo::serialization::V1CanonicalCodec::decodeNetworkFrame(bytes);
  } catch (const std::exception &) {
  }
  try {
    (void)nodo::serialization::V1CanonicalCodec::decodeStateLeaf(bytes);
  } catch (const std::exception &) {
  }
  try {
    (void)nodo::serialization::V1CanonicalCodec::decodeSystemRecord(bytes);
  } catch (const std::exception &) {
  }
  try {
    (void)nodo::serialization::V1CanonicalCodec::decodeSignedPeerRecord(bytes);
  } catch (const std::exception &) {
  }
  return 0;
}
