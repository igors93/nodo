// Decisions of the payment document codec and carriers, compared with the
// independent decoder by scripts/verify_payment_request_vectors.py --probe.
// Each input line is "<mode> <hex>" with "-" for empty input: D decodes a
// document, L, Q and F open a link, QR payload or file carrier. Each output
// line is "1 <document ID>" or "0" for D, and "1 <document hex>" or
// "0 CARRIER" or "0 MALFORMED" for carriers.

#include "crypto/Hex.hpp"
#include "payment/PaymentDocuments.hpp"

#include <exception>
#include <iostream>
#include <string>

int main() {
  using nodo::payment::Carrier;
  using nodo::payment::CarrierStatus;
  using nodo::payment::PaymentDocumentCodec;
  std::ios::sync_with_stdio(false);
  std::string mode;
  std::string hex;
  try {
    while (std::cin >> mode >> hex) {
      std::vector<std::uint8_t> bytes;
      if (hex != "-") {
        const auto raw = nodo::crypto::hexDecode(hex);
        bytes.assign(raw.begin(), raw.end());
      }
      if (mode == "D") {
        std::string line = "0";
        try {
          line = "1 " + PaymentDocumentCodec::decode(bytes).id.toHex();
        } catch (const nodo::payment::CodecError &) {
        }
        std::cout << line << '\n';
        continue;
      }
      if (mode != "L" && mode != "Q" && mode != "F") {
        std::cerr << "unknown probe mode\n";
        return 2;
      }
      const Carrier carrier = mode == "L" ? Carrier::LINK : mode == "Q" ? Carrier::QR : Carrier::FILE;
      const auto result = PaymentDocumentCodec::openCarrier(carrier, bytes);
      if (result.status == CarrierStatus::OK) {
        std::cout << "1 " << nodo::crypto::hexEncode(result.document) << '\n';
      } else {
        std::cout << (result.status == CarrierStatus::CARRIER ? "0 CARRIER\n" : "0 MALFORMED\n");
      }
    }
  } catch (const std::exception &error) {
    std::cerr << "payment probe failed: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
