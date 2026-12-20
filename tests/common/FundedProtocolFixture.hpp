#pragma once

#include "ConsensusPhaseTestFixtures.hpp"
#include "TestFramework.hpp"
#include "core/StateTransitionEngine.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <memory>

namespace nodo::test::fundedProtocol {
inline constexpr std::int64_t timestamp = 1'900'000'000;

inline const crypto::KeyPair &validator() {
  static const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("fixture-validator");
  return key;
}

inline const crypto::KeyPair &sender() {
  static const auto key = consensusTestUserKey("fixture-sender");
  return key;
}

inline const config::GenesisConfig &genesis() {
  static const config::GenesisConfig parameters{
      config::NetworkParameters::developmentLocal(), timestamp,
      {config::BootstrapValidatorConfig::funded(validator(), 1, 1'000'000, "fixture")},
      {fundedConsensusTestAccount(sender())}, "funded-protocol-test"};
  return parameters;
}

inline const config::GenesisBuildResult &base() {
  static const auto built = config::GenesisBuilder::build(genesis());
  require(built.built(), built.reason());
  return built;
}

// Rebuild the actual parent, including the lot ledger and the fee schedule.
// Sync and chain verification call this with the prefix preceding the block.
inline core::StateTransitionPreviewContext context(const core::Blockchain &parent) {
  const auto state = node::ProtocolStateTransition::replayToTip(genesis(), parent, 0);
  return node::ProtocolStateTransition::contextFromReplayState(
      genesis(), state, 0, std::make_shared<node::ProtocolExecutionState>(state.execution));
}

inline core::Block draft(const core::Blockchain &parent) {
  const crypto::Ed25519SignatureProvider ed;
  const auto height = parent.nextHeight();
  const auto tx = core::TransactionBuilder::buildSignedTransfer(
      {"fixture-recipient", utils::Amount{100}, utils::Amount{10'000}, height,
       parent.tipTimestamp()}, crypto::Signer(sender(), ed), genesis().networkParameters().chainId());
  const auto record = core::LedgerRecord::fromTransaction(
      tx, crypto::CryptoPolicy::developmentPolicy(), crypto::SecurityContext::USER_TRANSACTION,
      parent.tipTimestamp() + 1);
  return core::Block(height, parent.tipHash(), {record}, parent.tipTimestamp() + 1);
}

inline core::Block committed(const core::Blockchain &parent) {
  const auto candidate = draft(parent);
  const auto result = core::StateTransitionEngine::executeBlock(candidate, context(parent));
  require(result.accepted(), "Funded transfer failed. " + result.reason());
  return core::Block(candidate.index(), candidate.parent(), candidate.records(),
                     candidate.timestamp(), result.stateRoot(), result.receiptsRoot(),
                     result.resources());
}
} // namespace nodo::test::fundedProtocol
