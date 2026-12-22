#ifndef NODO_PAYMENT_PAYMENT_VERIFIER_HPP
#define NODO_PAYMENT_PAYMENT_VERIFIER_HPP

#include "payment/PaymentDocuments.hpp"

#include <map>
#include <optional>
#include <string_view>
#include <utility>

/*
 * Opening requests, verifying standalone evidence, matching a payment and
 * checking a merchant acknowledgement (roadmap 2.16,
 * docs/spec/payment-requests.md). Tests only: nothing here signs, submits,
 * fulfills or refunds.
 */
namespace nodo::payment {

enum class OpenDecision : std::uint8_t {
  ACCEPTED,
  DUPLICATE,
  CONFLICT,
  CARRIER,
  MALFORMED,
  WRONG_NETWORK,
  BAD_SIGNATURE,
  UNKNOWN_ISSUER,
  REVOKED_KEY,
  CHANGED_KEY,
  STALE_VIEW,
  ANCHOR_MISMATCH,
  EXPIRED
};

enum class EvidenceDecision : std::uint8_t {
  ACCEPTED,
  MALFORMED,
  WRONG_NETWORK,
  UNTRUSTED,
  BAD_CONTINUITY,
  BAD_CERTIFICATE,
  BAD_INCLUSION,
  BAD_TRANSFER,
  BAD_EFFECT
};

enum class MatchResult : std::uint8_t { PAID, REVIEW, UNRESOLVED, REJECTED };

enum class AcknowledgementDecision : std::uint8_t {
  ACCEPTED,
  MALFORMED,
  BAD_SIGNATURE,
  WRONG_ISSUER,
  MISMATCH,
  WRONG_STATUS,
  BROKEN_CHAIN
};

std::string_view decisionName(OpenDecision decision);
std::string_view decisionName(EvidenceDecision decision);
std::string_view decisionName(MatchResult result);
std::string_view decisionName(AcknowledgementDecision decision);

// What the paying wallet established independently of any request.
struct WalletContext {
  std::uint8_t profile = 0;
  std::string chainId;
  Bytes32 genesisHash;
  // Confirmed keys of the intended merchant; true marks a revoked key.
  std::map<Bytes32, bool> issuers;
  std::uint64_t tip = 0;
  std::map<std::uint64_t, Bytes32> history;
};

class RequestRegister {
public:
  explicit RequestRegister(WalletContext context) : m_context(std::move(context)) {}
  OpenDecision open(Carrier carrier, std::span<const std::uint8_t> bytes);

private:
  WalletContext m_context;
  std::map<std::pair<Bytes32, RequestId>, Bytes> m_opened;
};

struct EvidencePins {
  std::uint8_t profile = 0;
  std::string chainId;
  Bytes32 genesisHash;
  Bytes32 trustedSetRoot;
};

// Public facts an accepted bundle establishes.
struct PaymentFacts {
  std::uint8_t profile = 0;
  std::string chainId;
  Bytes32 genesisHash;
  std::uint64_t anchorHeight = 0;
  Bytes32 anchorBlockId;
  std::uint64_t inclusionHeight = 0;
  Bytes32 blockId;
  Bytes32 transactionId;
  Bytes32 outputId;
  Bytes32 recipient;
  std::uint64_t amount = 0;
};

struct EvidenceCheck {
  EvidenceDecision decision = EvidenceDecision::MALFORMED;
  std::optional<PaymentFacts> facts;
};

EvidenceCheck verifyEvidence(std::span<const std::uint8_t> evidence, const EvidencePins &pins);

// The request must already be open; the evidence is checked against the
// request's own network and the trusted set root.
MatchResult matchPayment(const Request &request, std::span<const std::uint8_t> evidence,
                         const Bytes32 &trustedSetRoot);

AcknowledgementDecision
verifyAcknowledgement(std::span<const std::uint8_t> acknowledgement,
                      std::span<const std::uint8_t> request,
                      std::span<const std::uint8_t> evidence, const Bytes32 &trustedSetRoot,
                      std::optional<std::span<const std::uint8_t>> previous);

} // namespace nodo::payment

#endif
