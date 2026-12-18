#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "core/Transaction.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureBundle.hpp"
#include "node/PersistentMempoolStore.hpp"

#include <string>

namespace {

using namespace nodo;

// Every development text object must be byte-canonical: 2.6 removed signed
// objects whose bytes a relayer could change.
template <typename Object>
void checkText(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Object::deserialize(text); },
      [](const auto &value) { return value.serialize(); });
}

void checkGossip(const std::string &text) {
  const auto decoded =
      fuzz::decode("PersistentMempoolStore::deserializeGossip", [&] {
        return node::PersistentMempoolStore::deserializeGossip(
            text, crypto::CryptoPolicy::developmentPolicy(),
            crypto::SecurityContext::USER_TRANSACTION, "nodo-localnet-1");
      });
  if (!decoded.has_value() || !decoded->has_value()) {
    return;
  }
  const core::Transaction &transaction = (*decoded)->transaction;
  fuzz::require(
      node::PersistentMempoolStore::serializeForGossip(
          transaction,
          transaction.signatureBundle().signatures().front().publicKey(),
          (*decoded)->acceptedAt) == text,
      "PersistentMempoolStore::deserializeGossip",
      "accepted gossip is not canonical");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 8);
  if (!input.has_value()) {
    return 0;
  }
  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(input->bytes(), fuzz::V1::Kind::TRANSACTION);
    break;
  case 1:
    checkText<core::Transaction>("Transaction::deserialize", input->text());
    break;
  case 2:
    checkText<crypto::SignatureBundle>("SignatureBundle::deserialize",
                                       input->text());
    break;
  case 3:
    checkGossip(input->text());
    break;
  case 4:
    checkText<core::ValidatorRegistrationPayload>(
        "ValidatorRegistrationPayload::deserialize", input->text());
    break;
  case 5:
    checkText<core::ValidatorKeyRotationPayload>(
        "ValidatorKeyRotationPayload::deserialize", input->text());
    break;
  case 6:
    checkText<core::GovernanceProposalPayload>(
        "GovernanceProposalPayload::deserialize", input->text());
    break;
  default:
    checkText<core::GovernanceVotePayload>(
        "GovernanceVotePayload::deserialize", input->text());
    break;
  }
  return 0;
}
