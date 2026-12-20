#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"
#include "config/GenesisRegistry.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionPayload.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/AddressDerivation.hpp"
#include "crypto/KeyPair.hpp"
#include "economics/BurnRecord.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "node/StakingRegistry.hpp"
#include "serialization/ObjectCodec.hpp"
#include "utils/Amount.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;
constexpr std::int64_t kTimestamp = 1900000000;
using nodo::test::require;

// Truncating trailing bytes is a reliable corruption test: encode() packs
// fields tightly with no padding, so removing bytes from the end always
// starves whatever field CanonicalReader is mid-read on, guaranteeing a
// throw. Flipping an arbitrary bit is not reliable for this purpose — it may
// land inside a free-text field (e.g. governance title/description) and
// still decode to a different, but perfectly well-formed, value: canonical
// encoding has no checksum, so a still-valid-but-different payload is not
// "corruption" in a way the codec can (or should) detect on its own.
std::string truncateHex(const std::string &hex, std::size_t bytesToRemove) {
  const std::size_t charsToRemove = std::min(hex.size(), bytesToRemove * 2);
  return hex.substr(0, hex.size() - charsToRemove);
}

std::string deterministicValidatorAddress(const std::string &seed) {
  const crypto::KeyPair keyPair =
      crypto::KeyPair::createDeterministicBls12381KeyPair(seed);
  return crypto::AddressDerivation::deriveFromPublicKey(keyPair.publicKey())
      .value();
}

// ---------------------------------------------------------------------------
// supply
// ---------------------------------------------------------------------------

void testSupplyDomainRoundTrip() {
  const utils::Amount supply = utils::Amount::fromRawUnits(123456789);
  const std::string encoded = node::SupplyDomainCodec::encode(supply);
  const utils::Amount decoded = node::SupplyDomainCodec::decode(encoded);
  require(decoded == supply, "supply round-trip must preserve raw units");

  const crypto::Hash256 root = node::SupplyDomainCodec::calculateRoot(supply);
  require(!root.isZero(), "supply root must not be empty");
  require(node::SupplyDomainCodec::validateRoot(supply, root),
          "supply root must self-validate");
  require(!node::SupplyDomainCodec::validateRoot(
              utils::Amount::fromRawUnits(1), root),
          "supply root must reject a different value");

  bool threw = false;
  try {
    node::SupplyDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted supply payload must fail to decode");
}

// ---------------------------------------------------------------------------
// burns
// ---------------------------------------------------------------------------

void testBurnsDomainRoundTrip() {
  const std::vector<economics::BurnRecord> burns = {
      economics::BurnRecord(nodo::test::testHash("burn-b"), 10, 1, "addr-1",
                            utils::Amount::fromRawUnits(500), economics::BurnType::FEE_BURN),
      economics::BurnRecord(nodo::test::testHash("burn-a"), 20, 2, "addr-2",
                            utils::Amount::fromRawUnits(750), economics::BurnType::SLASH_BURN),
      economics::BurnRecord(nodo::test::testHash("burn-c"), 30, 3, "addr-3",
                            utils::Amount::fromRawUnits(250),
                            economics::BurnType::VOLUNTARY_BURN)};

  const std::string encoded = node::BurnsDomainCodec::encode(burns);
  auto reference = serialization::beginObject(serialization::ObjectKind::BURN_STATE);
  reference.writeUInt32(3);
  for (const auto index : {1, 0, 2}) {
    reference.writeString(burns[index].encode());
  }
  economics::BurnHistory history{burns[0]};
  const auto original = history;
  history.add(burns[2]);
  history.add(burns[1]);
  require(encoded == reference.byteString() && history.encode() == encoded &&
              node::BurnsDomainCodec::encode(history.records()) == encoded &&
              original.size() == 1 && original.records().front().burnId() == burns[0].burnId(),
          "inserting at both ends must preserve canonical bytes and the original version");
  bool duplicate = false;
  try {
    history.add(burns[0]);
  } catch (const std::invalid_argument &) {
    duplicate = true;
  }
  require(duplicate && history.encode() == encoded,
          "a duplicate burn must leave the domain unchanged");
  const std::vector<economics::BurnRecord> decoded =
      node::BurnsDomainCodec::decode(encoded);
  require(decoded.size() == 3, "burns round-trip must preserve record count");
  require(decoded[0].burnId() == nodo::test::testHash("burn-a") && decoded[1].burnId() == nodo::test::testHash("burn-b") &&
              decoded[2].burnId() == nodo::test::testHash("burn-c"),
          "burns must be canonically ordered by burnId regardless of input "
          "order");
  require(decoded[1].burnType() == economics::BurnType::FEE_BURN &&
              decoded[1].amount().rawUnits() == 500,
          "decoded burn fields must match the original record");

  require(node::BurnsDomainCodec::validateRoot(
              burns, node::BurnsDomainCodec::calculateRoot(burns)),
          "burns root must self-validate");

  bool threw = false;
  try {
    node::BurnsDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted burns payload must fail to decode");
}

// ---------------------------------------------------------------------------
// staking
// ---------------------------------------------------------------------------

node::StakingRegistry buildStakingFixture() {
  std::map<std::string, economics::StakeAccount> accounts;
  accounts.emplace("validator-1",
                   economics::StakeAccount("validator-1",
                                            utils::Amount::fromRawUnits(1850),
                                            utils::Amount::fromRawUnits(50),
                                            false, false));

  node::StakePositionView active;
  active.ownerAddress = "owner-1";
  active.validatorAddress = "validator-1";
  active.activeAmount = utils::Amount::fromRawUnits(1000);
  active.rewardsPending = utils::Amount::fromRawUnits(50);
  active.lockHeight = 10;
  active.activationHeight = 11;
  active.status = node::StakePositionStatus::ACTIVE;

  node::StakePositionView unbonding;
  unbonding.ownerAddress = "owner-2";
  unbonding.validatorAddress = "validator-1";
  unbonding.activeAmount = utils::Amount::fromRawUnits(500);
  unbonding.pendingActivationAmount = utils::Amount::fromRawUnits(200);
  unbonding.pendingUnbondingAmount = utils::Amount::fromRawUnits(100);
  unbonding.slashedAmount = utils::Amount::fromRawUnits(50);
  unbonding.lockHeight = 20;
  unbonding.activationHeight = 21;
  unbonding.unbondingStartHeight = 30;
  unbonding.withdrawableHeight =
      30 + node::StakingRegistry::UNBONDING_DELAY_BLOCKS;
  unbonding.unbondingStartTime = 1'900'000'000;
  unbonding.withdrawableTime = unbonding.unbondingStartTime +
      node::AccountabilityWindow::kUnbondingSeconds +
      node::AccountabilityWindow::kFutureBlockSkewSeconds;
  unbonding.status = node::StakePositionStatus::UNBONDING;

  node::StakeLifecycleRecord record;
  record.recordId = nodo::test::testHash("lifecycle-1");
  record.action = node::StakeAction::DEPOSIT;
  record.transactionId = nodo::test::testHash("tx-1");
  record.ownerAddress = "owner-1";
  record.validatorAddress = "validator-1";
  record.amount = utils::Amount::fromRawUnits(1000);
  record.activeAfter = utils::Amount::fromRawUnits(1000);
  record.blockHeight = 10;
  record.activationHeight = 11;

  return node::StakingRegistry::restore(
      std::move(accounts), {active, unbonding}, {record});
}

void testStakingDomainRoundTrip() {
  const node::StakingRegistry staking = buildStakingFixture();
  const std::string encoded = node::StakingDomainCodec::encode(staking);
  const node::StakingRegistry decoded =
      node::StakingDomainCodec::decode(encoded);

  require(node::StakingDomainCodec::encode(decoded) == encoded,
          "staking decode must re-encode byte-identically");
  require(decoded.accounts().size() == 1,
          "staking round-trip must preserve account count");
  require(decoded.lifecycleRecords().size() == 1,
          "staking round-trip must preserve lifecycle records");

  const std::vector<node::StakePositionView> positions = decoded.positions();
  require(positions.size() == 2,
          "staking round-trip must preserve every position");
  bool foundUnbonding = false;
  for (const auto &position : positions) {
    if (position.ownerAddress == "owner-2") {
      foundUnbonding = true;
      require(position.status == node::StakePositionStatus::UNBONDING,
              "position status must round-trip");
      require(position.pendingUnbondingAmount.rawUnits() == 100,
              "position pending-unbonding amount must round-trip");
      require(position.withdrawableHeight ==
                  30 + node::StakingRegistry::UNBONDING_DELAY_BLOCKS,
              "position withdrawable height must round-trip");
    }
  }
  require(foundUnbonding, "owner-2 position must survive round-trip");

  require(node::StakingDomainCodec::validateRoot(
              staking, node::StakingDomainCodec::calculateRoot(staking)),
          "staking root must self-validate");

  bool threw = false;
  try {
    node::StakingDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted staking payload must fail to decode");
}

// ---------------------------------------------------------------------------
// governance
// ---------------------------------------------------------------------------

node::GovernanceExecutor buildGovernanceFixture() {
  std::vector<node::GovernanceParameterChange> applied = {
      node::GovernanceParameterChange(
          nodo::test::testHash("proposal-executed"), node::GovernanceParameterTarget::MINIMUM_FEE_RAW,
          std::nullopt, 250, 201, kTimestamp + 201)};
  std::vector<node::GovernanceParameterChange> pending = {
      node::GovernanceParameterChange::pending(
          nodo::test::testHash("proposal-pending"),
          node::GovernanceParameterTarget::MINIMUM_VALIDATOR_COUNT, 5,
          900)};

  node::GovernanceExecutor::ProposalRecord parameterProposal;
  parameterProposal.proposalId = nodo::test::testHash("proposal-executed");
  parameterProposal.proposerAddress = "proposer-1";
  parameterProposal.payload = core::GovernanceProposalPayload::parameterChange(
      nodo::core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 250, 201, 1, 99);
  parameterProposal.createdHeight = 100;
  parameterProposal.createdAt = kTimestamp;
  parameterProposal.votingStartHeight = 101;
  parameterProposal.votingEndHeight = 199;
  parameterProposal.totalEligibleWeight = 1000;
  parameterProposal.status = node::GovernanceProposalStatus::EXECUTED;
  parameterProposal.finalTally = node::GovernanceTallySnapshot(
      nodo::test::testHash("proposal-executed"), 700, 100, 50, 850, 1000, true, true);
  parameterProposal.decidedAtHeight = 200;
  parameterProposal.decidedAt = kTimestamp + 200;
  parameterProposal.executedAtHeight = 201;
  parameterProposal.executedAt = kTimestamp + 201;
  parameterProposal.outcome = node::GovernanceOutcome::PARAMETER_APPLIED;
  parameterProposal.votes = {
      {"validator-a", core::GovernanceVoteChoice::YES, 700, 150,
       kTimestamp + 150, nodo::test::testHash("tx-vote-a")},
      {"validator-b", core::GovernanceVoteChoice::NO, 100, 160,
       kTimestamp + 160, nodo::test::testHash("tx-vote-b")},
      {"validator-c", core::GovernanceVoteChoice::ABSTAIN, 50, 170,
       kTimestamp + 170, nodo::test::testHash("tx-vote-c")}};

  node::GovernanceExecutor::ProposalRecord treasuryProposal;
  treasuryProposal.proposalId = nodo::test::testHash("proposal-treasury");
  treasuryProposal.proposerAddress = "proposer-2";
  treasuryProposal.payload = core::GovernanceProposalPayload::treasurySpend(
      "recipient-address", 5000, 1, 99);
  treasuryProposal.createdHeight = 300;
  treasuryProposal.createdAt = kTimestamp + 300;
  treasuryProposal.votingStartHeight = 301;
  treasuryProposal.votingEndHeight = 399;
  treasuryProposal.totalEligibleWeight = 1000;
  treasuryProposal.status = node::GovernanceProposalStatus::QUEUED_FOR_EXECUTION;
  treasuryProposal.finalTally = node::GovernanceTallySnapshot(
      nodo::test::testHash("proposal-treasury"), 900, 0, 0, 900, 1000, true, true);
  treasuryProposal.decidedAtHeight = 400;
  treasuryProposal.decidedAt = kTimestamp + 400;
  treasuryProposal.outcome = node::GovernanceOutcome::TREASURY_QUEUED;
  treasuryProposal.treasuryExecutableAtHeight = 500;
  treasuryProposal.votes = {{"validator-a", core::GovernanceVoteChoice::YES,
                             900, 350, kTimestamp + 350, nodo::test::testHash("tx-vote-d")}};

  auto queued = treasuryProposal;
  queued.proposalId = pending.front().proposalId();
  queued.payload = core::GovernanceProposalPayload::parameterChange(
      core::GovernanceParameterTarget::MINIMUM_VALIDATOR_COUNT, 5, 900, 1, 99);
  queued.outcome = node::GovernanceOutcome::PARAMETER_QUEUED;
  queued.treasuryExecutableAtHeight = 0;
  queued.finalTally = node::GovernanceTallySnapshot(
      queued.proposalId, 900, 0, 0, 900, 1000, true, true);
  queued.votes.front().transactionId = nodo::test::testHash("tx-vote-e");
  return node::GovernanceExecutor::restore(
      std::move(applied), std::move(pending),
      {parameterProposal, treasuryProposal, queued});
}

void testGovernanceDomainRoundTrip() {
  const node::GovernanceExecutor governance = buildGovernanceFixture();
  const std::string encoded = node::GovernanceDomainCodec::encode(governance);
  const node::GovernanceExecutor decoded =
      node::GovernanceDomainCodec::decode(encoded);

  require(node::GovernanceDomainCodec::encode(decoded) == encoded,
          "governance decode must re-encode byte-identically");
  require(decoded.appliedChanges().size() == 1,
          "governance round-trip must preserve applied changes");
  require(decoded.pendingChanges().size() == 1,
          "governance round-trip must preserve pending changes");

  const std::vector<node::GovernanceExecutor::ProposalRecord> proposals =
      decoded.allProposalRecords();
  require(proposals.size() == 3,
          "governance round-trip must preserve every proposal");

  for (const auto &changes : {
           std::vector<node::GovernanceParameterChange>{},
           std::vector<node::GovernanceParameterChange>{node::GovernanceParameterChange::pending(
               decoded.pendingChanges().front().proposalId(),
               node::GovernanceParameterTarget::MINIMUM_VALIDATOR_COUNT, 6, 900)}}) {
    bool rejected = false;
    try {
      (void)node::GovernanceExecutor::restore(decoded.appliedChanges(), changes, proposals);
    } catch (const std::invalid_argument &) {
      rejected = true;
    }
    require(rejected, "missing or altered approved action must be rejected");
  }

  bool foundExecuted = false;
  bool foundTreasury = false;
  for (const auto &proposal : proposals) {
    if (proposal.proposalId == nodo::test::testHash("proposal-executed")) {
      foundExecuted = true;
      require(proposal.outcome == node::GovernanceOutcome::PARAMETER_APPLIED,
              "typed outcome must survive a round trip");
      require(proposal.executedAt == kTimestamp + 201,
              "executedAt must survive round-trip (dropped by the old text "
              "serialize())");
      require(proposal.votes.size() == 3,
              "every vote must survive round-trip");
      for (const auto &vote : proposal.votes) {
        if (vote.validatorAddress == "validator-c") {
          require(vote.choice == core::GovernanceVoteChoice::ABSTAIN,
                  "vote choice must round-trip");
          require(vote.castAt == kTimestamp + 170,
                  "vote castAt must survive round-trip (dropped by the old "
                  "text serialize())");
        }
      }
    }
    if (proposal.proposalId == nodo::test::testHash("proposal-treasury")) {
      foundTreasury = true;
      require(proposal.treasuryExecutableAtHeight == 500,
              "treasuryExecutableAtHeight must survive round-trip (absent "
              "from the old text serialize())");
      require(proposal.treasuryBalanceBeforeExecution.rawUnits() == 0,
              "treasuryBalanceBeforeExecution must survive round-trip");
    }
  }
  require(foundExecuted && foundTreasury,
          "both proposals must be present after round-trip");

  require(node::GovernanceDomainCodec::validateRoot(
              governance, node::GovernanceDomainCodec::calculateRoot(governance)),
          "governance root must self-validate");

  bool threw = false;
  try {
    node::GovernanceDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted governance payload must fail to decode");
}

// ---------------------------------------------------------------------------
// validators
// ---------------------------------------------------------------------------

core::ValidatorRegistry buildValidatorsFixture() {
  core::ValidatorRegistry registry;

  struct Fixture {
    std::string seed;
    core::ValidatorRegistrationStatus status;
    std::uint64_t stakeAmount;
    std::uint64_t jailUntilEpoch;
    std::uint64_t exitRequestHeight;
    std::string owner;
  };
  const std::vector<Fixture> fixtures = {
      {"codec-validator-active", core::ValidatorRegistrationStatus::ACTIVE,
       2'000'000, 0, 0, "owner-a"},
      {"codec-validator-jailed", core::ValidatorRegistrationStatus::JAILED,
       1'500'000, 5, 0, "owner-b"},
      {"codec-validator-exit", core::ValidatorRegistrationStatus::EXIT_REQUESTED,
       1'200'000, 0, 42, "owner-c"},
      {"codec-validator-pending",
       core::ValidatorRegistrationStatus::PENDING_ACTIVATION, 1'000'000, 0, 0,
       "owner-d"}};

  for (const Fixture &fixture : fixtures) {
    const crypto::KeyPair keyPair =
        crypto::KeyPair::createDeterministicBls12381KeyPair(fixture.seed);
    const std::string address =
        crypto::AddressDerivation::deriveFromPublicKey(keyPair.publicKey())
            .value();
    const core::ValidatorRegistrationRecord record(
        address, keyPair, 1, "metadata-" + fixture.seed,
        kTimestamp);
    const core::ValidatorRegistryEntry entry(
        record, fixture.status, kTimestamp + 1, fixture.stakeAmount,
        fixture.jailUntilEpoch, fixture.exitRequestHeight, fixture.owner);
    require(registry.restoreEntry(entry),
            "validators fixture restoreEntry failed for " + fixture.seed);
  }
  return registry;
}

void testValidatorsDomainRoundTrip() {
  const core::ValidatorRegistry validators = buildValidatorsFixture();
  const std::string encoded = node::ValidatorsDomainCodec::encode(validators);
  const core::ValidatorRegistry decoded =
      node::ValidatorsDomainCodec::decode(encoded);

  require(node::ValidatorsDomainCodec::encode(decoded) == encoded,
          "validators decode must re-encode byte-identically");
  require(decoded.size() == 4,
          "validators round-trip must preserve every entry");
  require(decoded.jailedValidatorAddresses().size() == 1,
          "jailed status must round-trip");
  require(decoded.exitRequestedValidatorAddresses().size() == 1,
          "exit-requested status must round-trip");
  require(decoded.pendingValidatorAddresses().size() == 1,
          "pending-activation status must round-trip");
  require(decoded.activeValidatorAddresses().size() == 1,
          "active status must round-trip");

  require(node::ValidatorsDomainCodec::validateRoot(
              validators,
              node::ValidatorsDomainCodec::calculateRoot(validators)),
          "validators root must self-validate");

  bool threw = false;
  try {
    node::ValidatorsDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted validators payload must fail to decode");
}

// ---------------------------------------------------------------------------
// slashing
// ---------------------------------------------------------------------------

consensus::ValidatorPenaltyLedger buildSlashingFixture() {
  // ValidatorPenaltyDecision::isValid() requires penaltyId to equal the
  // content-derived hash computed internally by
  // ValidatorPenaltyDecision::create(evidence, policy, ...) (see
  // ValidatorPenaltyApplication.cpp's computePenaltyId, not exposed
  // publicly), so fixtures must go through that factory rather than the raw
  // constructor with an arbitrary id.
  consensus::ValidatorPenaltyLedger ledger;
  const consensus::ValidatorPenaltyPolicy policy(3000, 5000, 20, false);

  const consensus::SlashingEvidenceRecord warningEvidence(
      nodo::test::testHash("evidence-warning"), consensus::SlashingEvidenceType::INVALID_SIGNATURE,
      deterministicValidatorAddress("codec-slashing-warned"), nodo::test::testHash("payload-hash-1"),
      consensus::SlashingEvidenceSeverity::WARNING, kTimestamp);
  const consensus::ValidatorPenaltyDecision warningDecision =
      consensus::ValidatorPenaltyDecision::create(warningEvidence, policy,
                                                  kTimestamp);
  require(ledger.applyDecision(warningDecision).applied(),
          "slashing fixture warning decision must apply");

  const consensus::SlashingEvidenceRecord slashEvidence(
      nodo::test::testHash("evidence-slash"), consensus::SlashingEvidenceType::DOUBLE_VOTE,
      deterministicValidatorAddress("codec-slashing-slashed"),
      nodo::test::testHash("payload-hash-2"), consensus::SlashingEvidenceSeverity::SLASHABLE,
      kTimestamp + 1);
  const consensus::ValidatorPenaltyDecision slashDecision =
      consensus::ValidatorPenaltyDecision::create(slashEvidence, policy,
                                                  kTimestamp + 1);
  require(ledger.applyDecision(slashDecision).applied(),
          "slashing fixture slash decision must apply");

  return ledger;
}

void testSlashingDomainRoundTrip() {
  const consensus::ValidatorPenaltyLedger ledger = buildSlashingFixture();
  const std::vector<consensus::ValidatorPenaltyDecision> originalDecisions =
      ledger.allDecisions();
  require(originalDecisions.size() == 2,
          "slashing fixture must contain two decisions");

  const std::string encoded = node::SlashingDomainCodec::encode(ledger);
  const consensus::ValidatorPenaltyLedger decoded =
      node::SlashingDomainCodec::decode(encoded);

  require(node::SlashingDomainCodec::encode(decoded) == encoded,
          "slashing decode must re-encode byte-identically");
  require(decoded.size() == 2,
          "slashing round-trip must preserve every decision");

  for (const consensus::ValidatorPenaltyDecision &original :
       originalDecisions) {
    const consensus::ValidatorPenaltyDecision *found =
        decoded.decisionByPenaltyId(original.penaltyId());
    require(found != nullptr &&
                found->slashAmountRawUnits() == original.slashAmountRawUnits() &&
                found->jailEpochs() == original.jailEpochs() &&
                found->action() == original.action() &&
                found->validatorAddress() == original.validatorAddress(),
            "decoded decision fields must match the original decision");
  }

  require(node::SlashingDomainCodec::validateRoot(
              ledger, node::SlashingDomainCodec::calculateRoot(ledger)),
          "slashing root must self-validate");

  bool threw = false;
  try {
    node::SlashingDomainCodec::decode(truncateHex(encoded, 4));
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "corrupted slashing payload must fail to decode");
}

// ---------------------------------------------------------------------------
// full ProtocolExecutionState + validator_weights cross-validation
// ---------------------------------------------------------------------------

void testIncrementalDomainVersions() {
  node::ProtocolExecutionState state;
  core::AccountStateView accounts;
  const auto check = [&] {
    auto rebuilt = state;
    rebuilt.encoded.reset();
    const auto full = node::encodeChangedDomains(rebuilt).values();
    const auto expectedDigest = crypto::taggedHash("GOVERNANCE-STATE", full.at("governance"));
    require(state.governanceDigest() == expectedDigest,
            "an overlay must not use its predecessor's governance digest");
    const auto &cached = node::encodeChangedDomains(state);
    require(cached.values() == full && state.governanceDigest() == expectedDigest,
            "cached bytes and governance digest must match a full encoding");
    require(core::StateRootCalculator::calculateProtocolStateRoot(accounts, cached) ==
                core::StateRootCalculator::calculateProtocolStateRoot(accounts, full),
            "cached protocol commitment must match a full rebuild");
  };
  state.governance = node::GovernanceExecutor::historical();
  state.staking = node::StakingRegistry::historical();
  check();
  const auto historical = state;
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  const auto live = node::ProtocolStateTransition::initialExecutionState(genesis);
  state.governance.activateTypedEncoding();
  state.staking = live.staking;
  state.lots = live.lots;
  check();
  require(historical.governanceDigest() != state.governanceDigest(),
          "changing profiles must invalidate even an empty governance domain");
  state.governance = buildGovernanceFixture();
  check();
  const auto original = state;
  const auto previous = node::encodeChangedDomains(state);
  require(state.encoded == original.encoded,
          "an unchanged overlay should retain the entire encoded version");
  state.supply = utils::Amount::fromRawUnits(12345);
  check();
  const auto &changed = node::encodeChangedDomains(state);
  for (const auto &[name, entry] : previous.entries()) {
    require((entry.bytes == changed.entries().at(name).bytes) == (name != "supply"),
            "a supply change must replace only the supply domain");
  }
  require(state.governance.advanceToHeight(900, kTimestamp + 900) == 1,
          "expected one queued parameter change");
  check();
  require(original.governanceDigest() == original.governance.digest() &&
              original.governanceDigest() != state.governanceDigest(),
          "advancing governance must preserve the prior version's digest");
  require(state.governance.newlyExecutedTreasuryProposals(original.governance).empty(),
          "a parameter change must not generate treasury evidence");
}

void testNewlyExecutedTreasuryProposals() {
  const auto before = buildGovernanceFixture();
  auto records = before.allProposalRecords();
  const auto id = nodo::test::testHash("proposal-treasury");
  for (auto &record : records) {
    if (record.proposalId == id) {
      record.status = node::GovernanceProposalStatus::EXECUTED;
      record.outcome = node::GovernanceOutcome::TREASURY_EXECUTED;
      record.executedAtHeight = 500;
      record.executedAt = kTimestamp + 500;
      record.treasuryBalanceBeforeExecution = utils::Amount::fromRawUnits(10000);
    }
  }
  const auto after = node::GovernanceExecutor::restore(
      before.appliedChanges(), before.pendingChanges(), std::move(records));
  const std::vector<crypto::Hash256> expected{id};
  require(after.newlyExecutedTreasuryProposals(before) == expected &&
              after.newlyExecutedTreasuryProposals({}) == expected,
          "treasury execution must be detected across independent versions");
  const auto restored = node::GovernanceExecutor::decode(after.encode());
  require(after.newlyExecutedTreasuryProposals(after).empty() &&
              restored.newlyExecutedTreasuryProposals(after).empty() &&
              before.newlyExecutedTreasuryProposals(after).empty(),
          "unchanged or previously executed proposals must not be emitted");
}

void testProtocolDomainCodecFullStateRoundTrip() {
  node::ProtocolExecutionState state;
  state.validators = buildValidatorsFixture();
  state.staking = buildStakingFixture();
  state.governance = buildGovernanceFixture();
  state.penaltyLedger = buildSlashingFixture();
  state.supply = utils::Amount::fromRawUnits(987654321);
  state.burns = {economics::BurnRecord(
      nodo::test::testHash("full-state-burn"), 5, 0, "addr-full",
      utils::Amount::fromRawUnits(42), economics::BurnType::FEE_BURN)};

  const auto projection = node::ProtocolDomainCodec::encodeHistoricalProjection(state);
  const auto legacy = node::ProtocolDomainCodec::decodeHistoricalProjection(projection);
  require(projection.size() == 7 && node::ProtocolDomainCodec::encodeHistoricalProjection(legacy) == projection,
          "pre-ledger projection must preserve all original bytes");

  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  state = node::ProtocolStateTransition::initialExecutionState(genesis);
  const auto domains = node::ProtocolDomainCodec::encodeState(state);
  require(domains.size() == 8 && domains.at("coin_lots") == state.lots.encode() &&
              node::CoinLotsDomainCodec::validateRoot(state.lots,
                  crypto::taggedHash("STATE-DOMAIN/coin_lots", domains.at("coin_lots"))),
          "the small archive must carry all eight domains including the actual lot bytes");

  const node::ProtocolExecutionState decoded =
      node::ProtocolDomainCodec::decodeState(domains);
  const std::map<std::string, std::string> reEncoded =
      node::ProtocolDomainCodec::encodeState(decoded);
  require(reEncoded == domains,
          "decoding then re-encoding the full protocol state must be "
          "byte-identical");

  const auto reject = [](auto action, const std::string &why) {
    try { action(); } catch (const std::exception &) { return; }
    throw std::runtime_error(why);
  };
  const auto &bytes = domains.at("coin_lots");
  require(decoded.lots.sharesWith(node::CoinLotsDomainCodec::decode(bytes)),
          "an identical ledger was decoded twice");
  auto wrongCount = bytes;
  wrongCount.back() ^= 1;
  reject([&] { node::CoinLotsDomainCodec::decode(wrongCount); },
         "a one-byte change reused a cached ledger");
  const auto other = node::MonetaryLots::genesis(
      config::GenesisRegistry::get("localnet-soak").genesis());
  require(!node::CoinLotsDomainCodec::decode(other.encode()).sharesWith(decoded.lots) &&
              !node::CoinLotsDomainCodec::decode(bytes).sharesWith(decoded.lots),
          "the one-entry decoder cache leaked an older or different ledger");
  reject([&] { node::ProtocolDomainCodec::decodeState(projection); },
         "a historical projection cannot stand in for the current ledger");
  reject([&] { node::ProtocolDomainCodec::decodeHistoricalProjection(domains); },
         "a current ledger must not be dropped during historical decoding");
  auto absent = state;
  absent.lots = {};
  reject([&] { node::ProtocolDomainCodec::encodeState(absent); }, "encoded a missing lot ledger");
  auto changed = domains;
  changed.erase("coin_lots");
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "accepted a missing ledger");
  changed["unknown"] = domains.at("coin_lots");
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "accepted a renamed ledger");
  changed = domains;
  changed["unknown"] = "unknown";
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "ignored uncommitted data");
  changed = domains;
  changed["coin_lots"] += "x";
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "ignored trailing ledger bytes");
  changed["coin_lots"] = truncateHex(domains.at("coin_lots"), 1);
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "accepted a truncated ledger");
  changed["coin_lots"] = crypto::sha256(domains.at("coin_lots")).toBytes();
  reject([&] { node::ProtocolDomainCodec::decodeState(changed); }, "accepted only a ledger digest");

  // Tamper with validator_weights only: decodeState must reject it even
  // though every individual domain still decodes fine on its own.
  std::map<std::string, std::string> tampered = domains;
  tampered["validator_weights"] =
      node::ValidatorWeightsDomainCodec::calculateRoot(core::ValidatorRegistry())
          .toHex();
  bool threw = false;
  try {
    node::ProtocolDomainCodec::decodeState(tampered);
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw,
          "decodeState must reject a validator_weights root that does not "
          "match the validators payload");

  std::map<std::string, std::string> missingDomain = domains;
  missingDomain.erase("staking");
  threw = false;
  try {
    node::ProtocolDomainCodec::decodeState(missingDomain);
  } catch (const std::exception &) {
    threw = true;
  }
  require(threw, "decodeState must reject a missing domain");
}

} // namespace

int main() {
  try {
    testSupplyDomainRoundTrip();
    testBurnsDomainRoundTrip();
    testStakingDomainRoundTrip();
    testGovernanceDomainRoundTrip();
    testValidatorsDomainRoundTrip();
    testSlashingDomainRoundTrip();
    testIncrementalDomainVersions();
    testNewlyExecutedTreasuryProposals();
    testProtocolDomainCodecFullStateRoundTrip();
    std::cout << "Protocol domain codec tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Protocol domain codec tests failed: " << error.what()
              << '\n';
    return 1;
  }
}
