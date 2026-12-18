#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "consensus/SlashingEvidence.hpp"
#include "consensus/ValidatorVoteRecord.hpp"
#include "node/SlashingEvidenceMessages.hpp"

#include <string>

namespace {

using namespace nodo;

template <typename Object>
void checkText(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Object::deserialize(text); },
      [](const auto &value) { return value.serialize(); });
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
    checkText<consensus::ValidatorVoteRecord>(
        "ValidatorVoteRecord::deserialize", input->text());
    break;
  case 3:
    checkText<consensus::DoubleVoteEvidence>("DoubleVoteEvidence::deserialize",
                                             input->text());
    break;
  case 4:
    checkText<consensus::ProposerEquivocationEvidence>(
        "ProposerEquivocationEvidence::deserialize", input->text());
    break;
  case 5:
    checkText<consensus::SlashingEvidenceRecord>(
        "SlashingEvidenceRecord::deserialize", input->text());
    break;
  case 6:
    checkText<node::SlashingEvidenceAnnouncement>(
        "SlashingEvidenceAnnouncement::deserialize", input->text());
    break;
  case 7:
    checkText<node::SlashingEvidenceInventory>(
        "SlashingEvidenceInventory::deserialize", input->text());
    break;
  case 8:
    checkText<node::SlashingEvidenceRequest>(
        "SlashingEvidenceRequest::deserialize", input->text());
    break;
  default:
    checkText<node::SlashingEvidenceResponse>(
        "SlashingEvidenceResponse::deserialize", input->text());
    break;
  }
  return 0;
}
