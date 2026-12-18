#include "FuzzSupport.hpp"
#include "V1Checks.hpp"

#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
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
#include "serialization/BlockCodec.hpp"
#include "serialization/LedgerRecordCodec.hpp"
#include "serialization/ProtocolMessageCodec.hpp"

#include <string>

namespace {

using namespace nodo;

template <typename Record>
void checkPayload(const char *decoder, const std::string &text) {
  (void)fuzz::canonical(
      decoder, text, [&] { return Record::deserialize(text); },
      [](const auto &value) { return value.serialize(); });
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
        "ValidationWorkRecord::deserialize", text);
    break;
  case 1:
    checkPayload<economics::ValidatorScoreRecord>(
        "ValidatorScoreRecord::deserialize", text);
    break;
  case 2:
    checkPayload<economics::ProtectionEpoch>("ProtectionEpoch::deserialize",
                                             text);
    break;
  case 3:
    checkPayload<economics::GenesisRewardRecord>(
        "GenesisRewardRecord::deserialize", text);
    break;
  case 4:
    checkPayload<economics::ValidatorPenaltyRecord>(
        "ValidatorPenaltyRecord::deserialize", text);
    break;
  case 5:
    checkPayload<economics::MintRecord>("MintRecord::deserialize", text);
    break;
  default:
    checkPayload<economics::ProtocolEvidence>("ProtocolEvidence::deserialize",
                                              text);
    break;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data,
                                      std::size_t size) {
  const auto input = fuzz::select(data, size, 9);
  if (!input.has_value()) {
    return 0;
  }
  const auto serialize = [](const auto &value) { return value.serialize(); };

  switch (input->selector) {
  case 0: // header, body, receipt, proposal, finalized artifact
    fuzz::checkV1TopLevel(input->bytes());
    break;
  case 1: {
    const std::string text = input->text();
    const auto block = fuzz::canonical(
        "BlockCodec::deserialize", text,
        [&] { return serialization::BlockCodec::deserialize(text); },
        serialize);
    if (block.has_value()) {
      fuzz::require(block->isValid(false) &&
                        block->hash() == crypto::sha256(block->headerPayload()),
                    "BlockCodec::deserialize",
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
    const auto block = fuzz::decode(
        "Block::deserialize", [&] { return core::Block::deserialize(text); });
    fuzz::require(block.has_value(), "Block::deserialize",
                  "malformed input must return nullopt, not throw");
    fuzz::require(!block->has_value() || (*block)->serialize() == text,
                  "Block::deserialize", "accepted input is not canonical");
    break;
  }
  case 3: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "LedgerRecordCodec::deserialize", text,
        [&] { return serialization::LedgerRecordCodec::deserialize(text); },
        serialize);
    const auto record = fuzz::decode("LedgerRecord::deserialize", [&] {
      return core::LedgerRecord::deserialize(text);
    });
    fuzz::require(record.has_value(), "LedgerRecord::deserialize",
                  "malformed input must return nullopt, not throw");
    fuzz::require(!record->has_value() || (*record)->serialize() == text,
                  "LedgerRecord::deserialize",
                  "accepted input is not canonical");
    break;
  }
  case 4: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "SignedBlockProposalMessage::deserialize", text,
        [&] { return node::SignedBlockProposalMessage::deserialize(text); },
        serialize);
    break;
  }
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
        "SignedBlockProposalMessage justification", text,
        [&] { return consensus::ProposalJustification::deserialize(text); },
        serialize);
    break;
  }
  case 7:
    (void)fuzz::decode(
        "FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents", [&] {
          return node::FinalizedBlockArtifactCodec::
              decodeBlockArtifactFileContents(input->text());
        });
    break;
  default:
    checkLedgerPayload(*input);
    break;
  }
  return 0;
}
