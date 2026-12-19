#include "FuzzSupport.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"
#include "core/CoinLot.hpp"
#include "core/EventLog.hpp"
#include "core/TransactionReceipt.hpp"
#include "core/ValidatorRegistry.hpp"
#include "economics/BurnRecord.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/PersistentBlockStateSync.hpp"
#include "node/StakingRegistry.hpp"
#include "p2p/PeerHandshakeManager.hpp"

// Decode one nested object independently. Mutations can then reach its
// fields without first rebuilding an enclosing snapshot or envelope.
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  using namespace nodo;
  const auto input = fuzz::select(data, size, 16);
  if (!input || input->size > (1U << 20U) + 1) {
    return 0;
  }

  const std::string text = input->text();
  switch (input->selector) {
  case 0:
    fuzz::canonical("CoinLot::decode", text,
                    [&] { return core::CoinLot::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 1:
    fuzz::canonical("EventLog::decode", text,
                    [&] { return core::EventLog::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 2:
    fuzz::canonical("TransactionReceipt::decode", text,
                    [&] { return core::TransactionReceipt::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 3:
    fuzz::canonical("BurnRecord::decode", text,
                    [&] { return economics::BurnRecord::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 4:
    fuzz::canonical("StakingRegistry::decode", text,
                    [&] { return node::StakingRegistry::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 5:
    fuzz::canonical("GovernanceExecutor::decode", text,
                    [&] { return node::GovernanceExecutor::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 6:
    fuzz::canonical("ValidatorRegistry::decode", text,
                    [&] { return core::ValidatorRegistry::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 7:
    fuzz::canonical("ValidatorRegistryEntry::decode", text,
                    [&] { return core::ValidatorRegistryEntry::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 8:
    fuzz::canonical("ValidatorRegistrationRecord::decode", text,
                    [&] { return core::ValidatorRegistrationRecord::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 9:
    fuzz::canonical("ValidatorPenaltyDecision::decode", text,
                    [&] { return consensus::ValidatorPenaltyDecision::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 10:
    fuzz::canonical("ValidatorPenaltyLedger::decode", text,
                    [&] { return consensus::ValidatorPenaltyLedger::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 11:
    fuzz::canonical("PeerChallengeMessage::decode", text,
                    [&] { return p2p::PeerChallengeMessage::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 12:
    fuzz::canonical("PeerHelloMessage::decode", text,
                    [&] { return p2p::PeerHelloMessage::decode(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 13: {
    using Sync = node::PersistentBlockStateSyncCodec;
    const auto bytes = input->bytes();
    fuzz::canonical("PersistentBlockStateSyncCodec::decodeBlockSyncItem", bytes,
                    [&] { return Sync::decodeBlockSyncItem(bytes); },
                    [](const auto &value) {
                      return Sync::encodeBlockSyncItem(value);
                    });
    break;
  }
  case 14:
    fuzz::canonical("StakingRegistry::decodeHistorical", text,
                    [&] { return node::StakingRegistry::decodeHistorical(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  case 15:
    fuzz::canonical("GovernanceExecutor::decodeHistorical", text,
                    [&] { return node::GovernanceExecutor::decodeHistorical(text); },
                    [](const auto &value) { return value.encode(); });
    break;
  }
  return 0;
}
