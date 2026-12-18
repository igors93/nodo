#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "consensus/SlashingEvidence.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "node/SlashingEvidenceMessages.hpp"

#include <string>

namespace {

using namespace nodo;

template <typename Object>
void checkObject(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Object::decode(text); },
      [](const auto &value) { return value.encode(); });
}

} // namespace

// Votes and the evidence messages that embed pairs of votes.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 10);
  if (!input.has_value()) {
    return 0;
  }
  switch (input->selector) {
  case 0:
    fuzz::checkV1TopLevel(input->bytes(), fuzz::V1::Kind::VOTE);
    break;
  case 1:
    fuzz::checkV1TopLevel(input->bytes(), fuzz::V1::Kind::EVIDENCE);
    break;
  case 2:
    checkObject<consensus::ValidatorVoteRecord>(
        "ValidatorVoteRecord::decode", input->text());
    break;
  case 3:
    checkObject<consensus::DoubleVoteEvidence>("DoubleVoteEvidence::decode",
                                             input->text());
    break;
  case 4:
    checkObject<consensus::ProposerEquivocationEvidence>(
        "ProposerEquivocationEvidence::decode", input->text());
    break;
  case 5:
    checkObject<consensus::SlashingEvidenceRecord>(
        "SlashingEvidenceRecord::decode", input->text());
    break;
  case 6:
    checkObject<node::SlashingEvidenceAnnouncement>(
        "SlashingEvidenceAnnouncement::decode", input->text());
    break;
  case 7:
    checkObject<node::SlashingEvidenceInventory>(
        "SlashingEvidenceInventory::decode", input->text());
    break;
  case 8:
    checkObject<node::SlashingEvidenceRequest>(
        "SlashingEvidenceRequest::decode", input->text());
    break;
  default:
    checkObject<node::SlashingEvidenceResponse>(
        "SlashingEvidenceResponse::decode", input->text());
    break;
  }
  return 0;
}
