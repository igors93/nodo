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
#include "serialization/ProtocolMessageCodec.hpp"

#include <string>

namespace {

using namespace nodo;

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
  const auto input = fuzz::select(data, size, 9);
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
  case 4: {
    const std::string text = input->text();
    (void)fuzz::canonical(
        "SignedBlockProposalMessage::decode", text,
        [&] { return node::SignedBlockProposalMessage::decode(text); },
        encode);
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
  default:
    checkLedgerPayload(*input);
    break;
  }
  return 0;
}
