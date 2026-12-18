#include "crypto/Hex.hpp"
#include "serialization/V1CanonicalCodec.hpp"

#include <exception>
#include <functional>
#include <iostream>
#include <map>
#include <string>
#include <vector>

// Prints the C++ codec's decision for each "<schema> <hex>" line of standard
// input, so scripts/verify_v1_vectors.py can compare it with its own decoder.
// "-" is the empty input.
int main() {
  using Codec = nodo::serialization::V1CanonicalCodec;
  using Bytes = std::vector<unsigned char>;
  const std::map<std::string, std::function<void(const Bytes &)>> decoders{
      {"top_level", [](const Bytes &raw) { (void)Codec::decodeTopLevel(raw); }},
      {"state_leaf",
       [](const Bytes &raw) { (void)Codec::decodeStateLeaf(raw); }},
      {"system_record",
       [](const Bytes &raw) { (void)Codec::decodeSystemRecord(raw); }},
      {"peer_record",
       [](const Bytes &raw) { (void)Codec::decodeSignedPeerRecord(raw); }},
  };

  std::string schema;
  std::string hex;
  while (std::cin >> schema >> hex) {
    const auto decoder = decoders.find(schema);
    if (decoder == decoders.end()) {
      std::cerr << "unknown schema: " << schema << "\n";
      return 2;
    }
    const Bytes raw = hex == "-" ? Bytes{} : nodo::crypto::hexDecode(hex);
    try {
      decoder->second(raw);
      std::cout << "accept\n";
    } catch (const std::exception &) {
      std::cout << "reject\n";
    }
  }
  return 0;
}
