// Accept and reject decisions of the protection evidence codec, compared with
// the independent decoder by scripts/verify_protection_evidence_vectors.py
// --probe. Each input line is "R <hex>" for a top-level record or "I <hex>"
// for version 1 public inputs, with "-" for empty input. Each output line is
// "<decoded> <signatures>".
// A pause needs the validator set, so its signatures are reported as 1.

#include "crypto/Hex.hpp"
#include "protection/ProtectionEvidence.hpp"

#include <exception>
#include <iostream>
#include <string>

int main() {
  using nodo::protection::CodecError;
  using nodo::protection::Kind;
  using nodo::protection::ProtectionEvidenceCodec;
  std::ios::sync_with_stdio(false);
  std::string mode;
  std::string hex;
  try {
    while (std::cin >> mode >> hex) {
      std::vector<std::uint8_t> bytes;
      bool decoded = false;
      bool signatures = false;
      try {
        // "-" stands for empty input, which has no hex token.
        if (hex != "-") {
          const auto raw = nodo::crypto::hexDecode(hex);
          bytes.assign(raw.begin(), raw.end());
        }
        if (mode == "R") {
          const auto record = ProtectionEvidenceCodec::decode(bytes);
          decoded = true;
          signatures = record.record.kind() == Kind::PAUSE ||
                       ProtectionEvidenceCodec::signaturesValid(record);
        } else if (mode == "I") {
          (void)ProtectionEvidenceCodec::decodePublicInputs(bytes);
          decoded = true;
          signatures = true;
        } else {
          std::cerr << "unknown probe mode\n";
          return 2;
        }
      } catch (const CodecError &) {
      }
      std::cout << (decoded ? 1 : 0) << ' ' << (signatures ? 1 : 0) << '\n';
    }
  } catch (const std::exception &error) {
    std::cerr << "protection probe failed: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
