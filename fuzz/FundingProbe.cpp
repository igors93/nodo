// Decisions of the funding evidence codec, compared with the independent
// decoder by scripts/verify_funding_evidence_vectors.py --probe. Each input
// line is "F <hex>", with "-" for empty input. Each output line is "1 <id>"
// for a decoded record or "0" for a refused one.

#include "crypto/Hex.hpp"
#include "funding/FundingEvidence.hpp"

#include <exception>
#include <iostream>
#include <string>

int main() {
  using nodo::funding::CodecError;
  using nodo::funding::FundingEvidenceCodec;
  std::ios::sync_with_stdio(false);
  std::string mode;
  std::string hex;
  try {
    while (std::cin >> mode >> hex) {
      if (mode != "F") {
        std::cerr << "unknown probe mode\n";
        return 2;
      }
      std::vector<std::uint8_t> bytes;
      if (hex != "-") {
        const auto raw = nodo::crypto::hexDecode(hex);
        bytes.assign(raw.begin(), raw.end());
      }
      try {
        const auto decoded = FundingEvidenceCodec::decode(bytes);
        std::cout << "1 " << decoded.id.toHex() << '\n';
      } catch (const CodecError &) {
        std::cout << "0\n";
      }
    }
  } catch (const std::exception &error) {
    std::cerr << "funding probe failed: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
