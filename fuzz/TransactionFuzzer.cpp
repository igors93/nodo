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

// Every runtime object must be byte-canonical: a relayer must not be able to
// change the bytes of a signed object.
template <typename Object>
void checkObject(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Object::decode(text); },
      [](const auto &value) { return value.encode(); });
}

void checkGossip(const std::string &bytes) {
  const auto decoded = fuzz::decode("PersistentMempoolStore::decodeGossip", [&] {
    return node::PersistentMempoolStore::decodeGossip(
        bytes, crypto::CryptoPolicy::developmentPolicy(),
        crypto::SecurityContext::USER_TRANSACTION, "nodo-localnet-1");
  });
  fuzz::require(decoded.has_value(), "PersistentMempoolStore::decodeGossip",
                "malformed input must return nullopt, not throw");
  if (!decoded->has_value()) {
    return;
  }
  fuzz::require(node::PersistentMempoolStore::encodeForGossip(
                    (*decoded)->transaction, (*decoded)->acceptedAt) == bytes,
                "PersistentMempoolStore::decodeGossip",
                "accepted gossip is not canonical");
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 9);
  if (!input.has_value()) {
    return 0;
  }
  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(input->bytes(), fuzz::V1::Kind::TRANSACTION);
    break;
  case 1:
    checkObject<core::Transaction>("Transaction::decode", input->text());
    break;
  case 2:
    checkObject<crypto::SignatureBundle>("SignatureBundle::decode",
                                       input->text());
    break;
  case 3:
    checkGossip(input->text());
    break;
  case 4:
    checkObject<core::ValidatorRegistrationPayload>(
        "ValidatorRegistrationPayload::decode", input->text());
    break;
  case 5:
    checkObject<core::ValidatorKeyRotationPayload>(
        "ValidatorKeyRotationPayload::decode", input->text());
    break;
  case 6:
    checkObject<core::GovernanceProposalPayload>(
        "GovernanceProposalPayload::decode", input->text());
    break;
  case 7:
    checkObject<core::GovernanceVotePayload>(
        "GovernanceVotePayload::decode", input->text());
    break;
  case 8: {
    const auto text = input->text();
    fuzz::canonical("GovernanceProposalPayload::decodeHistorical", text,
                    [&] { return core::GovernanceProposalPayload::decodeHistorical(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  }
  }
  return 0;
}
