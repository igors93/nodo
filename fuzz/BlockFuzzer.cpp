#include "FuzzSupport.hpp"
#include "ProposalFixture.hpp"
#include "RuntimeVectors.hpp"
#include "V1Checks.hpp"

#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "core/ProtocolLimits.hpp"
#include "crypto/Hash256.hpp"
#include "economics/GenesisRewardRecord.hpp"
#include "economics/MintRecord.hpp"
#include "economics/ProtectionEpoch.hpp"
#include "economics/ProtocolEvidence.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorPenaltyRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/SignedBlockProposalMessage.hpp"
#include "serialization/ObjectCodec.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <string>

namespace {

using namespace nodo;

bool checkSignedHeader(const std::string &bytes) {
  using Header = consensus::SignedProposalHeader;
  constexpr auto decoder = "SignedProposalHeader::decode";
  const auto header = fuzz::canonical(
      decoder, bytes, [&] { return Header::decode(bytes); },
      [](const auto &value) { return value.encode(); });
  if (!header) return false;
  const auto width = header->historicalPadding ? Header::kHistoricalBytes
                                               : Header::kEncodedBytes;
  fuzz::require(bytes.size() == width, decoder,
                "signed bytes must retain their original header profile");
  return true;
}

// The consensus loop observes the signed header before it can trust either
// attachment. Its acceptance and bytes must be independent of the tail.
void checkProposal(const std::string &text) {
  using Header = consensus::SignedProposalHeader;
  using Proposal = node::SignedBlockProposalMessage;
  constexpr auto decoder = "SignedBlockProposalMessage::decodeHeader";
  const auto observed = fuzz::decode(decoder, [&] {
    return Proposal::decodeHeader(text);
  });
  static const auto prefix =
      serialization::beginObject(serialization::ObjectKind::PROPOSAL).byteString();
  const auto encode = [](const auto &value) { return value.encode(); };
  bool hasHeader = false;
  if (text.starts_with(prefix) &&
      text.size() <= core::ProtocolLimits::MAX_NETWORK_PAYLOAD_BYTES &&
      text.size() >= prefix.size() + Header::kHistoricalBytes) {
    const auto bytes = text.substr(prefix.size(), Header::kEncodedBytes);
    // A short envelope may contain an authentic archived header. Its
    // standalone decoder must round-trip it, but live observation needs
    // the entire current slot even when no attachments follow.
    hasHeader = checkSignedHeader(bytes) && bytes.size() == Header::kEncodedBytes;
    fuzz::require(!observed || (!observed->historicalPadding && observed->encode() == bytes), decoder,
                  "observation must preserve the signed bytes");
  }
  fuzz::require(observed.has_value() == hasHeader, decoder,
                "only the envelope limit, prefix and fixed header matter");

  static const fuzz::ProposalFixture fixture;
  const auto &vectors = fuzz::RuntimeVectors::get();
  const bool authenticated = observed && observed->verify(
      fixture.address, fixture.validators, fixture.policy, fixture.provider);
  if (observed) {
    fuzz::observed("SignedProposalHeader::verify", authenticated);
    fuzz::observed("SignedProposalHeader::verify(BLS)", observed->verify(
        vectors.address, vectors.validators, fixture.policy, fixture.provider));
  }
  const auto proposal = fuzz::canonical(
      "SignedBlockProposalMessage::decode", text,
      [&] { return Proposal::decode(text); }, encode);
  if (!proposal) {
    return;
  }
  fuzz::require(observed && observed->encode() == proposal->signedHeader().encode(),
                decoder, "full proposal must contain the observed header");
  bool justified = true;
  if (proposal->justification().hasUnlockCertificate()) {
    const auto &qc = proposal->justification().unlockCertificate();
    justified = qc.blockHash() == proposal->block().hash() &&
                qc.previousHash() == proposal->block().previousHash() &&
                qc.blockIndex() == proposal->block().index() &&
                qc.round() < proposal->round() &&
                qc.verify(fixture.validators, fixture.policy, fixture.provider,
                          consensus::ValidatorVoteDecision::PREVOTE);
  }
  const bool verified = proposal->verify(
      fixture.address, fixture.validators, fixture.policy, fixture.provider);
  fuzz::observed("SignedBlockProposalMessage::verify", verified);
  fuzz::observed("SignedBlockProposalMessage::verify(BLS)", proposal->verify(
      vectors.address, vectors.validators, fixture.policy, fixture.provider));
  fuzz::require(verified == (authenticated && justified),
                "SignedBlockProposalMessage::verify",
                "every attached PREVOTE must certify the proposed block");
}

template <typename Record>
void checkPayload(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Record::decode(text); },
      [](const auto &value) { return value.encode(); });
}

// Replay decodes the payload of each ledger record by its type.
void checkLedgerPayload(const fuzz::Selected &outer) {
  const auto input = fuzz::select(outer.data, outer.size, 7);
  if (!input.has_value()) {
    return;
  }
  const std::string text = input->text();
  switch (input->selector) {
  case 0:
    checkPayload<economics::ValidationWorkRecord>(
        "ValidationWorkRecord::decode", text);
    break;
  case 1:
    checkPayload<economics::ValidatorScoreRecord>(
        "ValidatorScoreRecord::decode", text);
    break;
  case 2:
    checkPayload<economics::ProtectionEpoch>("ProtectionEpoch::decode",
                                             text);
    break;
  case 3:
    checkPayload<economics::GenesisRewardRecord>(
        "GenesisRewardRecord::decode", text);
    break;
  case 4:
    checkPayload<economics::ValidatorPenaltyRecord>(
        "ValidatorPenaltyRecord::decode", text);
    break;
  case 5:
    checkPayload<economics::MintRecord>("MintRecord::decode", text);
    break;
  default:
    checkPayload<economics::ProtocolEvidence>("ProtocolEvidence::decode",
                                              text);
    break;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 10);
  if (!input.has_value()) {
    return 0;
  }
  const auto encode = [](const auto &value) { return value.encode(); };

  switch (input->selector) {
  case 0: // header, body, receipt, proposal, finalized artifact
    fuzz::checkV1TopLevel(input->bytes());
    break;
  case 1: {
    const std::string text = input->text();
    const auto block = fuzz::canonical(
        "Block::decode", text, [&] { return core::Block::decode(text); },
        encode);
    if (block.has_value()) {
      fuzz::require(block->isValid(false) &&
                        block->hash() == block->header().blockId(),
                    "Block::decode",
                    "an accepted block must hash to its own identifier");
      // Evidence inside an accepted block is decoded during replay.
      (void)fuzz::decode("CanonicalSlashingTransition", [&] {
        return node::CanonicalSlashingTransition::doubleVoteEvidenceFromBlock(
            *block);
      });
    }
    break;
  }
  case 2: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "BlockHeader::decode", text,
        [&] { return core::BlockHeader::decode(text); }, encode);
    break;
  }
  case 3: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "LedgerRecord::decode", text,
        [&] { return core::LedgerRecord::decode(text); }, encode);
    break;
  }
  case 4:
    checkProposal(input->text());
    break;
  case 5: {
    const fuzz::Bytes bytes = input->bytes();
    (void)fuzz::canonical(
        "ProtocolMessageCodec::decodeBlockList", bytes,
        [&] {
          return serialization::ProtocolMessageCodec::decodeBlockList(bytes);
        },
        [](const auto &blocks) {
          return serialization::ProtocolMessageCodec::encodeBlockList(blocks);
        });
    break;
  }
  case 6: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "ProposalJustification::decode", text,
        [&] { return consensus::ProposalJustification::decode(text); },
        encode);
    break;
  }
  case 7:
    (void)fuzz::decode(
        "FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents", [&] {
          return node::FinalizedBlockArtifactCodec::
              decodeBlockArtifactFileContents(input->text());
        });
    break;
  case 8:
    checkLedgerPayload(*input);
    break;
  case 9:
    checkSignedHeader(input->text());
    break;
  }
  return 0;
}
