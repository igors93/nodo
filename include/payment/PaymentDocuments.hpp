#ifndef NODO_PAYMENT_PAYMENT_DOCUMENTS_HPP
#define NODO_PAYMENT_PAYMENT_DOCUMENTS_HPP

#include "crypto/Hash256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

/*
 * Off-chain payment documents (roadmap 2.16, docs/spec/payment-requests.md).
 *
 * A signed request, its QR, link and file carriers, the optional merchant
 * acknowledgement and a standalone payment evidence bundle. These are client
 * documents under prefix 0x5201. The V1, development, protection and funding
 * decoders reject them, their PAY/SIGN/ domains belong to no other registry
 * and no signature in them authorizes a debit. No node service reads them.
 */
namespace nodo::payment {

using Bytes = std::vector<std::uint8_t>;
using Bytes32 = crypto::Hash256;
using Signature = std::array<std::uint8_t, 64>;
using RequestId = std::array<std::uint8_t, 16>;

inline constexpr std::uint16_t kPaymentVersion = 0x5201;
inline constexpr std::size_t kCarrierBytes = 4096;
inline constexpr std::uint64_t kMaxAmount = 9'223'372'036'854'775'807ULL;
inline constexpr std::uint64_t kMaxEligibleHeights = 120;
inline constexpr std::string_view kTextPrefix = "NODO-PAY:";

// No document of this module can authorize a debit, refund or delivery.
inline constexpr bool kDocumentsAuthorizeSpending = false;

enum class Kind : std::uint16_t { REQUEST = 1, ACKNOWLEDGEMENT = 2, EVIDENCE = 3 };

// Every malformed, oversized, noncanonical or unknown document.
class CodecError : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

struct Request {
  std::uint16_t version = 1;
  std::uint8_t purpose = 1;
  std::uint8_t profile = 0; // 1 fixed-function V1, 2 isolated successor native
  std::string chainId;
  Bytes32 genesisHash;
  std::uint8_t asset = 1;
  Bytes32 destination;
  std::uint64_t amount = 0;
  RequestId requestId{};
  std::uint64_t openingHeight = 0;
  Bytes32 openingBlockId;
  std::uint64_t lastHeight = 0;
  Bytes32 issuerKey;
  Signature signature{};
  bool operator==(const Request &) const = default;
};

struct Acknowledgement {
  std::uint16_t version = 1;
  std::uint8_t purpose = 1;
  std::uint8_t profile = 0;
  std::string chainId;
  Bytes32 genesisHash;
  Bytes32 issuerKey;
  Bytes32 request;
  Bytes32 transactionId;
  Bytes32 outputId;
  std::uint64_t inclusionHeight = 0;
  std::uint64_t amount = 0;
  std::uint8_t status = 0; // 1 PAID, 2 REVIEW
  std::uint32_t revision = 0;
  std::optional<Bytes32> previous;
  Signature signature{};
  bool operator==(const Acknowledgement &) const = default;
};

// A V1 inclusion proof, siblings listed from the leaf upwards.
struct InclusionProof {
  std::uint32_t index = 0;
  std::uint32_t count = 0;
  std::vector<Bytes32> siblings;
  bool operator==(const InclusionProof &) const = default;
};

struct Evidence {
  std::uint16_t version = 1;
  std::uint8_t profile = 1;
  std::string chainId;
  Bytes32 genesisHash;
  std::uint64_t anchorHeight = 0;
  Bytes32 anchorBlockId;
  std::vector<Bytes> headers;
  Bytes certificate;
  Bytes validatorSet;
  Bytes transaction;
  InclusionProof transactionProof;
  Bytes receipt;
  InclusionProof receiptProof;
  Bytes outputLeaf;
  InclusionProof outputProof;
  bool operator==(const Evidence &) const = default;
};

using Document = std::variant<Request, Acknowledgement, Evidence>;

struct Decoded {
  Document document;
  Bytes bytes;
  Bytes32 id;
  Kind kind() const { return static_cast<Kind>(document.index() + 1); }
};

enum class Carrier { LINK, QR, FILE };
enum class CarrierStatus { OK, CARRIER, MALFORMED };

struct CarrierResult {
  CarrierStatus status = CarrierStatus::CARRIER;
  Bytes document;
};

class PaymentDocumentCodec {
public:
  static std::size_t maxBytes(Kind kind);
  static std::string_view name(Kind kind);

  // Strict decoding and intrinsic checks, nested V1 objects included.
  // Throws CodecError.
  static Decoded decode(std::span<const std::uint8_t> bytes);
  // Canonical bytes. Throws CodecError for a document its decoder refuses.
  static Bytes encode(const Document &document);
  static Bytes32 documentId(std::span<const std::uint8_t> bytes);
  // Signed bytes of a request or acknowledgement: all but the signature.
  static Bytes preimage(std::span<const std::uint8_t> bytes);

  // The link and QR text of a document, and the request inside a carrier.
  static std::string toText(std::span<const std::uint8_t> document);
  static CarrierResult openCarrier(Carrier carrier, std::span<const std::uint8_t> bytes);
  // Exact decimal NODO entry to raw units.
  static std::optional<std::uint64_t> parseDecimal(std::string_view text);

  static Bytes32 account(const Bytes32 &key);
  static Bytes32 treasuryAccount();

  // Ed25519 over H(domain, preimage) under the two PAY/SIGN/ domains only.
  static Signature sign(std::string_view domain, std::span<const std::uint8_t> preimage,
                        const std::array<std::uint8_t, 32> &seed);
  static bool verify(std::string_view domain, std::span<const std::uint8_t> preimage,
                     const Bytes32 &key, const Signature &signature);
  static Bytes32 publicKey(const std::array<std::uint8_t, 32> &seed);
  static bool isSigningDomain(std::string_view domain);
};

} // namespace nodo::payment

#endif
