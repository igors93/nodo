#include "node/ProtocolTransactionDomainExecutor.hpp"

#include "core/BlockCapacity.hpp"
#include "core/DomainPageError.hpp"
#include "core/State.hpp"
#include "core/TransactionPayload.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "economics/BurnRecord.hpp"
#include "economics/GovernanceApprovalBridge.hpp"
#include "node/BlockTransportCapacity.hpp"
#include "node/CanonicalSlashingTransition.hpp"
#include "node/AccountabilityWindow.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/FeeEconomics.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/StakeBacking.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/ValidatorStakeWeightUpdater.hpp"

#include <algorithm>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

// Only encodeChangedDomains can publish a cache. Keep the inputs and their
// commitments together so an overlay cannot supply unrelated cached hashes.
struct EncodedProtocolState {
  // Intermediate transaction versions need a state root, but only the
  // final version of the block normally needs a governance summary.
  struct GovernanceDigest {
    std::mutex mutex;
    std::optional<crypto::Hash256> value;
  };
  ProtocolExecutionState state;
  core::StateDomains domains;
  DomainTrees trees;
  std::shared_ptr<GovernanceDigest> governanceDigest;
};

namespace {

// Vote and execute transactions name their proposal in the target field, as
// the canonical spelling of its ID.
crypto::Hash256 proposalTarget(const core::Transaction &tx) {
  return crypto::Hash256::parseHex(tx.toAddress(), "governance proposal id");
}

class ProtocolTransactionDomainExecutor final
    : public core::TransactionDomainExecutor {
public:
  ProtocolTransactionDomainExecutor(
      ProtocolExecutionState state,
      core::ValidatorSetHistory validatorSetHistory,
      config::NetworkParameters networkParameters,
    crypto::Hash256 genesisId,
      std::shared_ptr<ProtocolExecutionState> tracker)
      : m_state(std::move(state)),
        m_validatorSetHistory(std::move(validatorSetHistory)),
        m_networkParameters(std::move(networkParameters)), m_genesisId(genesisId),
        m_tracker(std::move(tracker)), m_blockSupplyBefore(m_state.supply) {
    if (m_state.staking.isBacked() != m_networkParameters.metered() ||
        m_state.lots.initialized() != m_networkParameters.metered())
      throw std::invalid_argument("Execution profile and funded monetary state disagree.");
    encodeChangedDomains(m_state);
  }

  std::uint64_t maxTransactionsPerBlock() const override {
    return m_networkParameters.maxTransactionsPerBlock();
  }

  std::size_t accountedValidators(const core::Block &block) const override {
    const auto previous = m_validatorSetHistory.setAt(block.index());
    if (!BlockTransportCapacity::fitsCandidate(block, previous.size())) {
      throw std::invalid_argument("candidate exceeds the proposal or singleton sync budget.");
    }
    if (!ValidatorSetSchedule::isBoundary(block.index())) {
      if (m_state.staking.isBacked())
        StakeBacking::verifySelection(m_state, previous, block.index() + 1);
      return previous.size();
    }
    // Use the very same churn projection as recordNext. A pending key or an
    // absent voter cannot change the number charged to the current set.
    const auto next = ValidatorSetSchedule::project(
        previous, m_state.validators, block.index() / NODO_VALIDATOR_EPOCH_BLOCKS + 1,
        &m_state.staking);
    if (m_state.staking.isBacked())
      StakeBacking::verifySelection(m_state, next, block.index() + 1);
    return std::max(previous.size(), next.size());
  }

  core::TransactionDomainExecutionResult
  applyBurn(const core::Transaction &tx, const core::AccountStateView &accounts,
            std::uint64_t height, std::int64_t) override {
    return applyUser(tx, height, accounts, [&] {
      if (tx.amount() > m_state.supply)
        throw std::invalid_argument("Voluntary burn exceeds current supply.");
      m_state.supply = m_state.supply - tx.amount();
      m_state.burns.add(economics::BurnRecord(
          tx.id(), height, burnEpoch(height), tx.fromAddress(), tx.amount(),
          economics::BurnType::VOLUNTARY_BURN));
    });
  }

  core::TransactionDomainExecutionResult
  applyStakeDeposit(const core::Transaction &tx,
                    const core::AccountStateView &accounts,
                    std::uint64_t height, std::int64_t) override {
    return stakeDeposit(tx, accounts, height, false);
  }

  core::TransactionDomainExecutionResult
  applyStakeTopUp(const core::Transaction &tx,
                  const core::AccountStateView &accounts, std::uint64_t height,
                  std::int64_t) override {
    return stakeDeposit(tx, accounts, height, true);
  }

  core::TransactionDomainExecutionResult
  applyStakeUnlock(const core::Transaction &tx,
                   const core::AccountStateView &accounts, std::uint64_t height,
                   std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      const auto *entry = m_state.validators.entryForAddress(tx.toAddress());
      if (entry != nullptr && entry->eligibleForConsensus()) {
        const auto remaining = m_state.staking.activeStakeFor(tx.toAddress()).trySubtract(tx.amount());
        if (!remaining) {
          throw std::invalid_argument("Active aggregate stake is insufficient.");
        }
        if (remaining->rawUnits() < core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS) {
          throw std::invalid_argument("Active validator stake cannot be "
                                      "unlocked below the protocol minimum.");
        }
      }
      m_state.staking.requestUnlock(tx.fromAddress(), tx.toAddress(),
                                    tx.amount(), height, now, tx.id());
      if (m_state.staking.isBacked()) updateValidatorStake(tx.toAddress(), now);
    });
  }

  core::TransactionDomainExecutionResult
  applyStakeWithdraw(const core::Transaction &tx,
                     const core::AccountStateView &accounts,
                     std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      // Keep enough locked stake to cover every signing weight that can still
      // be proven by admissible evidence. This also covers an old key whose
      // stake has moved to a replacement key owned by the same operator.
      const auto *entry = m_state.validators.entryForAddress(tx.toAddress());
      if (m_state.staking.isBacked()) {
        StakeBacking::requireWithdrawalCoverage(m_state.staking, m_validatorSetHistory,
                                               tx.toAddress(), tx.amount(), height);
      } else if (entry != nullptr) {
        const std::string &operatorOwner = entry->ownerAddress();
        const std::uint64_t first =
            height > AccountabilityWindow::kEvidenceMaxAgeBlocks
                ? height - AccountabilityWindow::kEvidenceMaxAgeBlocks
                : 1;
        if (!m_validatorSetHistory.hasSet(first) ||
            !m_validatorSetHistory.hasSet(height))
          throw std::invalid_argument(
              "Historical validator set is incomplete for stake withdrawal.");
        unsigned __int128 required = 0;
        for (std::uint64_t scan = first;;) {
          const auto &selected = m_validatorSetHistory.setAt(scan);
          unsigned __int128 ownerWeight = 0;
          for (const auto &address : selected.eligibleValidatorAddresses()) {
            const auto *historical = selected.entryForAddress(address);
            if (historical != nullptr &&
                historical->ownerAddress() == operatorOwner)
              ownerWeight += selected.consensusWeightFor(address);
          }
          required = std::max(required, ownerWeight);
          const std::uint64_t throughBoundary =
              NODO_VALIDATOR_EPOCH_BLOCKS -
              ((scan - 1) % NODO_VALIDATOR_EPOCH_BLOCKS);
          if (height - scan < throughBoundary)
            break;
          scan += throughBoundary;
        }
        unsigned __int128 locked = 0;
        for (const auto &address : m_state.validators.validatorAddresses()) {
          const auto *current = m_state.validators.entryForAddress(address);
          if (current == nullptr || current->ownerAddress() != operatorOwner)
            continue;
          const auto account = m_state.staking.accountOrDefault(address);
          locked += (account.bondedAmount() - account.slashedAmount()).rawUnits();
        }
        const auto withdrawing = tx.amount().rawUnits();
        if (withdrawing > locked || locked - withdrawing < required)
          throw std::invalid_argument(
              "Withdrawal would release stake still backing slashable votes.");
      }
      m_state.staking.withdraw(tx.fromAddress(), tx.toAddress(), tx.amount(),
                               height, now, tx.id());
    });
  }

  core::TransactionDomainExecutionResult
  applyValidatorRegister(const core::Transaction &tx,
                         const core::AccountStateView &accounts,
                         std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      if (tx.amount().rawUnits() < core::ValidatorRegistry::MIN_VALIDATOR_STAKE_RAW_UNITS) {
        throw std::invalid_argument(
            "Validator registration stake is below protocol minimum.");
      }
      // Reserve future participation when accepting the registration. A
      // later activation must not create an impossible settlement. Exited
      // entries remain in economic history and consume no new epoch slot.
      if (!core::BlockCapacity::supportsEpoch(m_state.validators.size() + 1)) {
        std::size_t participants = 1;
        for (const auto &address : m_state.validators.validatorAddresses()) {
          const auto *entry = m_state.validators.entryForAddress(address);
          if (entry && !entry->exited()) ++participants;
        }
        if (!core::BlockCapacity::supportsEpoch(participants)) {
          throw std::invalid_argument("Block capacity cannot cover another epoch participant.");
        }
      }
      const core::ValidatorRegistrationPayload payload =
          core::ValidatorRegistrationPayload::decode(tx.data());
      const std::string validatorAddress =
          crypto::AddressDerivation::deriveFromPublicKey(
              payload.validatorPublicKey())
              .value();
      if (tx.toAddress() != validatorAddress) {
        throw std::invalid_argument(
            "Validator target does not match payload public key.");
      }
      m_state.staking.deposit(tx.fromAddress(), validatorAddress, tx.amount(),
                              height, false, tx.id(), m_state.staking.isBacked());
      const core::ValidatorRegistrationRecord record(
          validatorAddress, payload.validatorPublicKey(),
          ValidatorSetSchedule::activationEpoch(height),
          payload.metadataId().wire, now, payload.proofOfPossession());
      const auto registered = m_state.validators.registerPendingValidator(
          record, tx.amount().rawUnits(),
          tx.fromAddress());
      if (!registered.accepted())
        throw std::invalid_argument(registered.reason());
      // The registration allocation is pending until its activation epoch.
      if (m_state.staking.isBacked()) updateValidatorStake(validatorAddress, now);
    });
  }

  core::TransactionDomainExecutionResult
  applyValidatorExitRequest(const core::Transaction &tx,
                            const core::AccountStateView &accounts,
                            std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      const auto *entry = m_state.validators.entryForAddress(tx.toAddress());
      if (entry == nullptr || entry->ownerAddress() != tx.fromAddress()) {
        throw std::invalid_argument(
            "Validator exit requester is not the registered owner.");
      }
      const auto result =
          m_state.validators.requestExit(tx.toAddress(), height, now);
      if (!result.success())
        throw std::invalid_argument(result.reason());
      m_state.staking.requestValidatorExit(tx.fromAddress(), tx.toAddress(),
                                           height, now, tx.id());
      if (m_state.staking.isBacked()) updateValidatorStake(tx.toAddress(), now);
    });
  }

  core::TransactionDomainExecutionResult
  applyValidatorUnjailRequest(const core::Transaction &tx,
                              const core::AccountStateView &accounts,
                              std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      const auto *entry = m_state.validators.entryForAddress(tx.toAddress());
      if (entry == nullptr || entry->ownerAddress() != tx.fromAddress() ||
          !entry->jailed()) {
        throw std::invalid_argument("Validator unjail requester is "
                                    "unauthorized or validator is not jailed.");
      }
      m_state.staking.unjail(tx.toAddress());
      updateValidatorStake(tx.toAddress(), now);
      const auto result = m_state.validators.unjailValidator(
          tx.toAddress(), ValidatorLifecycle::epochIndexForBlock(height), now);
      if (!result.success())
        throw std::invalid_argument(result.reason());
    });
  }

  core::TransactionDomainExecutionResult
  applyValidatorKeyRotate(const core::Transaction &tx,
                          const core::AccountStateView &accounts,
                          std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      const core::ValidatorKeyRotationPayload payload =
          core::ValidatorKeyRotationPayload::decode(tx.data());
      if (payload.oldValidatorAddress() != tx.toAddress()) {
        throw std::invalid_argument("Validator key rotation target does not "
                                    "match payload old validator.");
      }
      const auto *entry = m_state.validators.entryForAddress(tx.toAddress());
      if (entry == nullptr || entry->ownerAddress() != tx.fromAddress()) {
        throw std::invalid_argument(
            "Validator key rotation requester is not the registered owner.");
      }
      if (entry->exited() ||
          entry->status() ==
              core::ValidatorRegistrationStatus::EXIT_REQUESTED) {
        throw std::invalid_argument(
            "Exited, deactivated, or exiting validators cannot rotate keys.");
      }
      const std::string newValidatorAddress = payload.newValidatorAddress();
      if (payload.activationEpoch() <
          ValidatorSetSchedule::activationEpoch(height)) {
        throw std::invalid_argument(
            "Validator key rotation activates before the minimum epoch delay.");
      }
      if (newValidatorAddress.empty() ||
          newValidatorAddress == tx.toAddress() ||
          m_state.validators.hasValidator(newValidatorAddress)) {
        throw std::invalid_argument(
            "Validator key rotation target public key is not unique.");
      }

      const core::ValidatorRegistrationRecord rotatedRecord(
          newValidatorAddress, payload.newValidatorPublicKey(),
          payload.activationEpoch(), payload.metadataId().wire, now,
          payload.proofOfPossession());
      const auto rotated = m_state.validators.rotateValidatorKey(
          tx.toAddress(), rotatedRecord, now);
      if (!rotated.success()) {
        throw std::invalid_argument(rotated.reason());
      }

      m_state.staking.rotateValidatorAddress(tx.toAddress(),
                                             newValidatorAddress,
                                             tx.fromAddress(), height, tx.id());
    });
  }

  core::TransactionDomainExecutionResult
  applyGovernanceProposal(const core::Transaction &tx,
                          const core::AccountStateView &accounts,
                          std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      if (isHistoricalReplay() && !tx.amount().isZero())
        throw std::invalid_argument("The historical proposal codec requires a zero amount.");
      // Rotations and exits earlier in this block must not lower the quorum
      // denominator committed when the proposal is created.
      const auto total = m_state.staking.isBacked()
                             ? m_validatorSetHistory.setAt(height).totalConsensusWeight()
                             : m_state.validators.totalConsensusWeight();
      std::string reason;
      if (!m_state.governance.submitProposal(
              tx.id(), tx.fromAddress(), tx.data(), height, now,
              total, reason)) {
        throw std::invalid_argument(reason);
      }
    });
  }

  core::TransactionDomainExecutionResult
  applyGovernanceVote(const core::Transaction &tx,
                      const core::AccountStateView &accounts,
                      std::uint64_t height, std::int64_t now) override {
    return applyUser(tx, height, accounts, [&] {
      const core::GovernanceVotePayload vote =
          core::GovernanceVotePayload::decode(tx.data());
      if (vote.proposalId() != proposalTarget(tx)) {
        throw std::invalid_argument(
            "Governance vote target does not match payload proposal id.");
      }
      const auto *voter =
          m_state.validators.entryForAddress(vote.validatorAddress());
      const bool authorizedOwner =
          voter != nullptr && (voter->ownerAddress() == tx.fromAddress() ||
                               (voter->ownerAddress().empty() &&
                                vote.validatorAddress() == tx.fromAddress()));
      if (voter == nullptr || !voter->eligibleForConsensus() ||
          !authorizedOwner) {
        throw std::invalid_argument(
            "Governance voter is not an authorized active validator.");
      }
      auto weight = voter->consensusWeight();
      if (m_state.staking.isBacked()) {
        const auto *lot = m_state.staking.registrationLot(vote.validatorAddress());
        if (!lot || lot->ownerAddress != tx.fromAddress()) {
          throw std::invalid_argument(
              "Governance voter has no matching registration stake.");
        }
        const auto frozen = m_validatorSetHistory.setAt(height);
        const auto *selected = frozen.entryForAddress(vote.validatorAddress());
        if (!selected || !selected->eligibleForConsensus() ||
            selected->ownerAddress() != tx.fromAddress()) {
          throw std::invalid_argument(
              "Governance voter is not in the voting set at this height.");
        }
        // Neither an increase awaiting selection nor stake already unlocking
        // may contribute to the ballot.
        weight = std::min(weight, selected->consensusWeight());
        if (StakeBacking::hasVoted(m_state.staking, m_state.governance,
                                   vote.proposalId(), vote.validatorAddress())) {
          throw std::invalid_argument("Validator has already voted on this proposal.");
        }
      }
      std::string reason;
      if (!m_state.governance.castVote(vote.proposalId(), vote.validatorAddress(),
                                       vote.choice(), weight, height, now,
                                       tx.id(), reason)) {
        throw std::invalid_argument(reason);
      }
    });
  }

  core::TransactionDomainExecutionResult
  applyGovernanceExecute(const core::Transaction &tx,
                         const core::AccountStateView &accounts,
                         std::uint64_t height, std::int64_t now) override {
    core::AccountStateView mutatedAccounts = accounts;
    return applyUser(
        tx, height, accounts,
        [&] {
          const crypto::Hash256 proposalId = proposalTarget(tx);
          const GovernanceExecutor::GovernanceProposalSnapshot snapshot =
              m_state.governance.proposalSnapshot(proposalId);
          if (snapshot.proposalId.isZero()) {
            throw std::invalid_argument("Governance proposal does not exist.");
          }

          const auto lifecycle =
              GovernanceLifecycleRecordBuilder::buildDecided(snapshot);
          if (!lifecycle.has_value()) {
            throw std::invalid_argument(
                "Governance proposal is not an approved treasury spend "
                "eligible for execution.");
          }

          const economics::GovernanceApprovalBridgeResult bridgeResult =
              economics::GovernanceApprovalBridge::
                  produceTreasuryApprovalFromVerifiedLifecycle(*lifecycle);
          if (!bridgeResult.isAccepted()) {
            throw std::invalid_argument(
                "Governance approval bridge rejected treasury execution: " +
                bridgeResult.reason());
          }

          const GovernanceExecutor::TreasuryExecutionOutcome outcome =
              m_state.governance.executeQueuedTreasuryProposal(
                  proposalId, height, now, treasuryPolicy(),
                  bridgeResult.treasuryApproval(), mutatedAccounts);
          if (!outcome.applied) {
            throw std::invalid_argument(outcome.reason);
          }
        },
        mutatedAccounts);
  }

  core::TransactionDomainExecutionResult
  finalizeBlock(const core::AccountStateView &accounts, utils::Amount totalFee,
                const std::vector<core::LedgerRecord> &protocolRecords,
                std::uint64_t blockHeight,
                std::int64_t blockTimestamp) override {
    // The transaction router has already debited the offered fee. Only the
    // historical policy credits part of that debit back to protocol accounts.
    core::AccountStateView settledAccounts = m_networkParameters.metered()
        ? accounts
        : ProtocolStateTransition::settleFees(accounts, blockHeight, totalFee);
    EpochRewardSettlement epochSettlement;
    try {
      epochSettlement = EpochRewardSettlementService::settleCanonicalRecords(
          blockHeight, blockTimestamp, protocolRecords, m_blockSupplyBefore,
          settledAccounts);
      if (EpochRewardSettlementService::isSettlementHeight(blockHeight)) {
        settledAccounts = epochSettlement.updatedAccounts();
      }
    } catch (const core::DomainPageError &) {
      throw;
    } catch (const std::exception &error) {
      return core::TransactionDomainExecutionResult::rejected(
          "EPOCH_REWARD_RULE_VIOLATION", error.what());
    }
    return atomically(
        accounts,
        [&] {
          const FeeEconomicBalance fees =
              FeeEconomics::buildFeeEconomicBalance(
                  blockHeight, totalFee, m_networkParameters.metered());
          if (fees.burnAmount() > m_state.supply)
            throw std::invalid_argument("Fee burn exceeds current supply.");
          // SupplyDelta validates gross issuance against the parent, even
          // when voluntary burns or fees would hide overflow in a net sum.
          const auto minted = epochSettlement.totalMinted();
          if (!m_blockSupplyBefore.tryAdd(minted))
            throw std::overflow_error("Gross issuance exceeds the monetary limit.");
          m_state.supply = m_state.supply + minted - fees.burnAmount();
          if (fees.burnAmount().isPositive()) {
            m_state.burns.add(economics::BurnRecord(
                economics::BurnRecord::feeBurnId(blockHeight), blockHeight, burnEpoch(blockHeight),
                "nodo_fee_pool", fees.burnAmount(), economics::BurnType::FEE_BURN));
          }
          m_state.governance.advanceToHeight(
              blockHeight + 1, blockTimestamp, &settledAccounts,
              m_networkParameters.treasuryTimelockBlocks());
          const crypto::ProtocolCryptoContext cryptoContext =
              crypto::ProtocolCryptoContext::fromNetworkName(
                  m_networkParameters.networkName());
          if (!cryptoContext.isValid())
            throw std::invalid_argument("Invalid protocol crypto context.");
          // Settlement records follow the sorted evidence prefix.
          const auto end = std::find_if(protocolRecords.begin(), protocolRecords.end(),
              [](const auto &record) {
                return record.type() != core::LedgerRecordType::SLASHING_EVIDENCE;
              });
          const auto burns = CanonicalSlashingTransition::applyEvidenceRecords(
              {protocolRecords.begin(), end}, blockHeight, blockTimestamp,
              m_validatorSetHistory, m_networkParameters, m_genesisId,
              cryptoContext.policy(), cryptoContext.signatureProvider(),
              m_state.penaltyLedger, m_state.validators, m_state.staking);
          for (const auto &burn : burns) {
            m_state.supply = m_state.supply - burn.amount();
            m_state.burns.add(burn);
          }
          // Legacy replay mirrored cumulative requested penalties. A funded
          // ledger applies each actual debit exactly once in evidence order.
          if (!m_state.staking.isBacked()) synchronizePenaltyState(blockHeight);
          m_state.staking.activatePending(blockHeight + 1);
          ValidatorStakeWeightUpdater::synchronizeAtEpochBoundary(
              blockHeight, blockTimestamp, m_state.staking, m_state.validators);
          ProtocolStateTransition::applyValidatorEpochTransition(
              m_state.validators, blockHeight, blockTimestamp);
          if (m_state.staking.isBacked()) {
            m_state.lots.settle(m_state, settledAccounts, blockHeight, totalFee,
                                protocolRecords, burns);
            StakeBacking::verify(settledAccounts, m_state, blockHeight);
          }
        },
        settledAccounts);
  }

  bool isHistoricalReplay() const override { return m_networkParameters.isHistoricalReplay(); }
  bool hasMonetaryLedger() const override { return m_networkParameters.metered(); }

  core::TransactionDomainExecutionResult applyTransfer(
      const core::Transaction &tx, const core::AccountStateView &accounts,
      std::uint64_t height) override {
    return applyUser(tx, height, accounts, [] {});
  }

  core::StateDomains domains() const override { return m_state.encoded->domains; }

  void publish() override {
    if (m_tracker) {
      auto result = m_state;
      *m_tracker = std::move(result);
    }
  }

private:
  ProtocolExecutionState m_state;
  core::ValidatorSetHistory m_validatorSetHistory;
  config::NetworkParameters m_networkParameters;
  crypto::Hash256 m_genesisId;
  std::shared_ptr<ProtocolExecutionState> m_tracker;
  utils::Amount m_blockSupplyBefore;
  utils::Amount m_pendingFees;

  std::uint64_t burnEpoch(std::uint64_t height) const {
    // Legacy roots were computed with epoch zero in the state domain.
    return m_networkParameters.metered() ? FeeEconomics::accountingEpoch(height) : 0;
  }

  template <typename Mutation>
  core::TransactionDomainExecutionResult
  applyUser(const core::Transaction &tx, std::uint64_t height,
            const core::AccountStateView &accounts, Mutation mutation) {
    return applyUser(tx, height, accounts, std::move(mutation), accounts);
  }

  // Keep domain changes and the funding check under one rollback boundary.
  // The caller owns the tentative account view and discards it on rejection.
  template <typename Mutation>
  core::TransactionDomainExecutionResult
  applyUser(const core::Transaction &tx, std::uint64_t height,
            const core::AccountStateView &accounts, Mutation mutation,
            const core::AccountStateView &resultingAccounts) {
    auto fees = m_pendingFees;
    auto result = atomically(accounts, [&] {
      mutation();
      if (hasMonetaryLedger()) {
        fees = fees + tx.fee();
        m_state.lots.apply(tx, height, m_state.governance);
        m_state.lots.verify(resultingAccounts, m_state, height, nullptr, fees);
      }
    }, resultingAccounts);
    if (result.applied()) m_pendingFees = fees;
    return result;
  }

  template <typename Mutation>
  core::TransactionDomainExecutionResult
  atomically(const core::AccountStateView &, Mutation mutation,
             const core::AccountStateView &resultingAccounts) {
    const ProtocolExecutionState before = m_state;
    try {
      mutation();
      encodeChangedDomains(m_state);
      return core::TransactionDomainExecutionResult::accepted(resultingAccounts,
                                                              domains());
    } catch (const core::DomainPageError &) {
      m_state = before;
      throw;
    } catch (const std::exception &error) {
      m_state = before;
      return core::TransactionDomainExecutionResult::rejected(
          "DOMAIN_RULE_VIOLATION", error.what());
    }
  }

  core::TransactionDomainExecutionResult
  stakeDeposit(const core::Transaction &tx,
               const core::AccountStateView &accounts, std::uint64_t height,
               bool topUp) {
    return applyUser(tx, height, accounts, [&] {
      if (m_state.staking.isSupersededAddress(tx.toAddress())) {
        throw std::invalid_argument(
            "Cannot add stake to a superseded rotated validator address.");
      }
      if (m_state.staking.accountOrDefault(tx.toAddress()).tombstoned()) {
        throw std::invalid_argument(
            "Cannot add stake to a tombstoned validator.");
      }
      m_state.staking.deposit(tx.fromAddress(), tx.toAddress(), tx.amount(),
                              height, topUp, tx.id());
    });
  }

  void updateValidatorStake(const std::string &validatorAddress,
                            std::int64_t now) {
    const auto *entry = m_state.validators.entryForAddress(validatorAddress);
    if (entry == nullptr)
      return;
    const auto result = m_state.validators.updateStake(
        validatorAddress, m_state.staking.activeStakeFor(validatorAddress).rawUnits(), now);
    if (!result.success())
      throw std::invalid_argument(result.reason());
  }

  economics::TreasuryPolicy treasuryPolicy() const {
    return economics::TreasuryPolicy(
        "nodo-treasury-policy-v1",
        utils::Amount::fromRawUnits(m_networkParameters.treasuryMaxSpendPerEpochRawUnits()),
        utils::Amount::fromRawUnits(m_networkParameters.treasuryMaxSpendPerProposalRawUnits()),
        m_networkParameters.treasuryTimelockBlocks(), true, false);
  }

  void synchronizePenaltyState(std::uint64_t blockHeight) {
    // applyPenaltyState replaces the live root as we walk the old version.
    const auto accounts = m_state.staking.accounts();
    for (const auto &[address, current] : accounts) {
      const auto totalSlash = utils::Amount::fromRawUnits(
          m_state.penaltyLedger.totalSlashAmountForValidator(address));
      const auto boundedSlash =
          std::clamp(totalSlash, current.slashedAmount(), current.bondedAmount());
      const bool tombstoned =
          current.tombstoned() ||
          m_state.penaltyLedger.validatorIsTombstoned(address);
      const bool jailed = tombstoned || current.jailed() ||
                          m_state.penaltyLedger.validatorIsJailed(address);
      m_state.staking.applyPenaltyState(
          address, boundedSlash, jailed,
          tombstoned, blockHeight);
    }
  }
};

} // namespace

std::map<std::string, std::string>
protocolExecutionDomains(const ProtocolExecutionState &state) {
  auto copy = state;
  return encodeChangedDomains(copy).values();
}

crypto::Hash256 ProtocolExecutionState::governanceDigest() const {
  if (!encoded || !governance.sharesWith(encoded->state.governance)) {
    return staking.isBacked() ? governance.digest() : governance.digestLegacy();
  }
  auto &digest = *encoded->governanceDigest;
  const std::lock_guard guard(digest.mutex);
  if (!digest.value) {
    const auto &entry = encoded->domains.entries().at("governance");
    digest.value = crypto::taggedHash("GOVERNANCE-STATE", *entry.bytes);
  }
  return *digest.value;
}

const core::StateDomains &encodeChangedDomains(ProtocolExecutionState &state) {
  if (state.governance.isHistorical() != state.staking.isHistorical()) {
    throw std::invalid_argument("Inconsistent state domain profiles.");
  }
  if (state.staking.isBacked() != state.lots.initialized())
    throw std::invalid_argument("Stake and monetary profiles differ.");
  const auto previous = state.encoded && state.encoded->state.staking.isBacked() == state.staking.isBacked()
                            ? state.encoded : nullptr;
  std::shared_ptr<EncodedProtocolState> version;
  const auto add = [&](const char *name, bool shared, const auto &encode) {
    if (previous && shared) {
      return;
    }
    if (!version) {
      version = std::make_shared<EncodedProtocolState>();
      if (previous) {
        version->domains = previous->domains;
        version->trees = previous->trees;
      }
    }
    version->domains.set(name, encode());
  };
  const ProtocolExecutionState none;
  const ProtocolExecutionState &old = previous ? previous->state : none;
  const bool sameValidators = state.validators.sharesWith(old.validators);
  const bool sameGovernance = previous && state.governance.sharesWith(old.governance);
  if (state.staking.isBacked()) {
    // Domain membership and outer leaf positions are fixed in this profile.
    // Newly inserted rows change a single binary path inside their domain.
    const auto rows = [&](const char *name, const auto &current, const auto &before) {
      add(name, current.sharesWith(before), [&] {
        auto &tree = version->trees[name];
        current.updateTree(tree, previous ? &before : nullptr);
        return tree.summary(name);
      });
    };
    add("burns", state.burns.sharesWith(old.burns), [&] {
      version->trees["burns"] = state.burns.tree();
      return state.burns.tree().summary("burns");
    });
    add("coin_lots", state.lots.sharesWith(old.lots), [&] {
      // A page refresh may replace the backing for an identical burn root.
      version->trees["burns"] = state.burns.tree();
      version->trees["coin_lots"] = state.lots.tree();
      version->trees["@coin_live"] = state.lots.liveTree();
      return state.lots.tree().summary("coin_lots");
    });
    rows("governance", state.governance, old.governance);
    rows("slashing", state.penaltyLedger, old.penaltyLedger);
    rows("staking", state.staking, old.staking);
    rows("validators", state.validators, old.validators);
  } else {
    add("burns", state.burns.sharesWith(old.burns), [&] { return state.burns.encode(); });
    add("governance", sameGovernance, [&] { return GovernanceDomainCodec::encode(state.governance); });
    add("slashing", state.penaltyLedger.sharesWith(old.penaltyLedger),
        [&] { return SlashingDomainCodec::encode(state.penaltyLedger); });
    add("staking", state.staking.sharesWith(old.staking),
        [&] { return StakingDomainCodec::encode(state.staking); });
    add("validators", sameValidators, [&] { return ValidatorsDomainCodec::encode(state.validators); });
  }
  add("supply", state.supply == old.supply,
      [&] { return SupplyDomainCodec::encode(state.supply); });
  add("validator_weights", sameValidators, [&] {
    return ValidatorWeightsDomainCodec::calculateRoot(state.validators).toBytes();
  });
  if (version) {
    version->governanceDigest =
        sameGovernance ? previous->governanceDigest
                       : std::make_shared<EncodedProtocolState::GovernanceDigest>();
    version->state = state;
    version->state.encoded.reset(); // Keep one version, not a chain.
    state.encoded = std::move(version);
  }
  return state.encoded->domains;
}

core::TransactionDomainExecutorFactory makeProtocolDomainExecutorFactory(
    ProtocolExecutionState initialState,
    core::ValidatorSetHistory validatorSetHistory,
    config::NetworkParameters networkParameters,
    crypto::Hash256 genesisId,
    std::shared_ptr<ProtocolExecutionState> resultTracker) {
  return [state = std::move(initialState),
          history = std::move(validatorSetHistory),
          params = std::move(networkParameters), genesisId,
          tracker = std::move(resultTracker)]() mutable {
    return std::make_unique<ProtocolTransactionDomainExecutor>(state, history,
                                                               params, genesisId, tracker);
  };
}

const DomainTrees &executionTrees(ProtocolExecutionState &state) {
  encodeChangedDomains(state);
  return state.encoded->trees;
}

ProtocolExecutionState restoreExecutionTrees(
    const core::AccountStateView &accounts, const DomainTrees &trees,
    const std::map<std::string, std::string> &summaries) {
  if (trees.size() != 8 || summaries.size() != 8 ||
      trees.at("accounts").root() != accounts.storageTree().root())
    throw std::invalid_argument("Unexpected persisted state tree directory.");
  for (const auto *name : {"burns", "coin_lots", "governance", "slashing", "staking", "validators"}) {
    if (trees.at(name).summary(name) != summaries.at(name))
      throw std::invalid_argument("State tree differs from its authenticated summary.");
  }
  ProtocolExecutionState state;
  state.validators = core::ValidatorRegistry::fromTree(trees.at("validators"));
  state.staking = StakingRegistry::fromTree(trees.at("staking"));
  state.penaltyLedger = consensus::ValidatorPenaltyLedger::fromTree(trees.at("slashing"));
  state.governance = GovernanceExecutor::fromTree(trees.at("governance"));
  state.burns = economics::BurnHistory::fromTree(trees.at("burns"));
  state.lots = MonetaryLots::fromTrees(trees.at("coin_lots"), trees.at("@coin_live"),
                                       accounts, state.burns);
  state.supply = SupplyDomainCodec::decode(summaries.at("supply"));
  if (!state.staking.isBacked() || state.governance.isHistorical() ||
      ValidatorWeightsDomainCodec::calculateRoot(state.validators).toBytes() !=
          summaries.at("validator_weights") ||
      SupplyDomainCodec::encode(state.supply) != summaries.at("supply"))
    throw std::invalid_argument("Noncanonical persisted domain state.");
  StakeBacking::verifyGovernance(state);
  auto version = std::make_shared<EncodedProtocolState>();
  version->governanceDigest = std::make_shared<EncodedProtocolState::GovernanceDigest>();
  version->state = state;
  version->domains = core::StateDomains(summaries);
  version->trees = trees;
  version->trees.erase("accounts");
  state.encoded = std::move(version);
  return state;
}

} // namespace nodo::node
