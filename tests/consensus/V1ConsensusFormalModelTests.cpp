#include "../common/SpecFile.hpp"
#include "../common/TestFramework.hpp"
#include "consensus/V1ConsensusFormalModel.hpp"
#include "consensus/V1WeightedProposerSchedule.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

using nodo::consensus::V1ConsensusFormalModel;
using nodo::test::require;
using BlockId = V1ConsensusFormalModel::BlockId;
using InvariantViolation = V1ConsensusFormalModel::InvariantViolation;
using ModelConfig = V1ConsensusFormalModel::ModelConfig;
using PersistenceRule = V1ConsensusFormalModel::PersistenceRule;
using Proposal = V1ConsensusFormalModel::Proposal;
using ReproposalRule = V1ConsensusFormalModel::ReproposalRule;
using Step = V1ConsensusFormalModel::Step;
using UnlockRule = V1ConsensusFormalModel::UnlockRule;
using ValidatorSpec = V1ConsensusFormalModel::ValidatorSpec;

void testQuorumAndConfigurationBoundaries() {
  require(!V1ConsensusFormalModel::quorumThreshold(0).has_value(),
          "zero total weight cannot have a quorum threshold");
  require(V1ConsensusFormalModel::quorumThreshold(3) == 3 &&
              V1ConsensusFormalModel::quorumThreshold(4) == 3 &&
              V1ConsensusFormalModel::quorumThreshold(6) == 5 &&
              V1ConsensusFormalModel::quorumThreshold(7) == 5 &&
              V1ConsensusFormalModel::quorumThreshold(9) == 7,
          "quorum threshold must strictly exceed two thirds of total weight");
  require(V1ConsensusFormalModel::minimumQuorumIntersection(9, 7) == 5 &&
              V1ConsensusFormalModel::minimumQuorumIntersection(7, 5) == 3 &&
              V1ConsensusFormalModel::minimumQuorumIntersection(4, 3) == 2,
          "two quorums must intersect in at least 2Q - W > W/3 weight");
  require(V1ConsensusFormalModel::faultBoundHolds(9, 2) &&
              !V1ConsensusFormalModel::faultBoundHolds(9, 3) &&
              V1ConsensusFormalModel::faultBoundHolds(7, 2) &&
              !V1ConsensusFormalModel::faultBoundHolds(6, 2),
          "fault bound must enforce strict 3B < W");

  ModelConfig invalid{};
  require(!V1ConsensusFormalModel::isConfigValid(invalid),
          "empty model configuration must be rejected");

  invalid.validators = {{0, false}, {2, false}};
  invalid.roundCount = 1;
  require(!V1ConsensusFormalModel::isConfigValid(invalid),
          "zero-weight validator must be rejected");

  invalid.validators = {{std::numeric_limits<std::uint64_t>::max(), false},
                        {1, false}};
  require(!V1ConsensusFormalModel::isConfigValid(invalid),
          "weight sum overflow must be rejected");

  invalid.validators = {{2, false}, {2, false}};
  invalid.roundCount = V1ConsensusFormalModel::kMaxRounds + 1;
  require(!V1ConsensusFormalModel::isConfigValid(invalid),
          "out-of-range round bound must be rejected");
  invalid.roundCount = 1;
  invalid.validators.front().priority = 1;
  require(!V1ConsensusFormalModel::initialState(invalid),
          "priorities must sum to zero");
  invalid.validators = {{2, false, 5}, {2, false, -5}};
  require(!V1ConsensusFormalModel::initialState(invalid),
          "a zero-sum vector can still exceed the normalized range");
  invalid.validators.front().priority = std::numeric_limits<__int128>::min();
  require(!V1ConsensusFormalModel::initialState(invalid),
          "invalid priority cannot overflow score arithmetic");
}

void testDerivedProposerOrder() {
  using Schedule = nodo::consensus::V1WeightedProposerSchedule;
  auto id = [](unsigned char byte) {
    Schedule::Digest digest{};
    digest.fill(byte);
    return digest;
  };
  auto schedule = Schedule::create(
      2, id(0xaa), {{id(1), 1}, {id(2), 3}, {id(3), 1}, {id(4), 1}});
  require(schedule.has_value(), "ADR 0012 reference set");
  ModelConfig config{};
  config.validators = {{1, false}, {3, false}, {1, false}, {1, false}};
  config.roundCount = 4;
  auto compare = [&](std::uint64_t height, unsigned char lastId) {
    auto state = V1ConsensusFormalModel::initialState(config);
    require(state.has_value(), "model must accept normalized priorities");
    for (std::uint64_t round = 0; round < 12; ++round) {
      const auto slot = state->proposer(round);
      require(slot && *slot < 4 &&
                  schedule->proposer(height, round) ==
                      id(*slot == 3 ? lastId : static_cast<unsigned char>(*slot + 1)),
              "derived rank must agree for all wraparound rounds");
    }
    return *state;
  };
  auto state = compare(1, 4);
  require(!V1ConsensusFormalModel::honestPropose(state, config, 0,
                                                  BlockId::VALID_B1),
          "a non-primary cannot propose at round zero");
  for (std::uint8_t r = 0; r < 3; ++r) {
    require(V1ConsensusFormalModel::honestPrevoteTimeout(state, config, 0) &&
                V1ConsensusFormalModel::honestPrecommitNil(state, config, 0) &&
                V1ConsensusFormalModel::honestAdvanceRound(state, config, 0, r + 1) &&
                V1ConsensusFormalModel::honestCrashRestart(state, config, 0) &&
                state.proposer(0) == 1 && state.proposer(3) == 3,
            "timeouts, nil rounds and restarts must preserve the ranking");
  }
  require(schedule->finalize(1, 3, id(4)), "late signer");
  config.validators = {{1, false, 1}, {3, false, -3}, {1, false, 1},
                       {1, false, 1}};
  compare(2, 4);
  Schedule::NextSet next{id(0xbb), {{id(1), 1}, {id(2), 3},
                                    {id(3), 1}, {id(5), 1}}};
  require(schedule->finalize(2, 0, id(1), next), "boundary signer");
  config.validators = {{1, false, -1}, {3, false, 3}, {1, false, 5},
                       {1, false, -7}};
  compare(3, 5);
}

void testExhaustiveV1SafetyValidityAndLiveness() {
  // Configuration 1: weighted 4-validator set matching NodoConsensusV1.cfg
  // (W = 9, B = 2, Q = 7, MinIntersection = 5, 3B = 6 < 9).
  ModelConfig weightedConfig{};
  weightedConfig.validators = {
      {3, false, 0},
      {2, false, -3},
      {2, false, -3},
      {2, true, 6},
  };
  weightedConfig.roundCount = 3;

  const auto weightedReport =
      V1ConsensusFormalModel::exploreModel(weightedConfig);
  require(weightedReport.configValid && weightedReport.faultBoundHolds,
          "weighted v1 model configuration must satisfy 3B < W");
  require(weightedReport.totalWeight == 9 &&
              weightedReport.byzantineWeight == 2 &&
              weightedReport.quorumWeight == 7 &&
              weightedReport.minQuorumIntersection == 5,
          "weighted v1 model arithmetic must match NodoConsensusV1.cfg");
  require(weightedReport.exploredStates > 200 &&
              weightedReport.finalizedStates > 0,
          "model checker must explore non-trivial reachable and finalized "
          "states");
  require(weightedReport.firstViolation == InvariantViolation::NONE,
          "all safety, validity, persistence, and accountability invariants "
          "must hold across every reachable state");
  require(weightedReport.postGstDeadlockStates == 0,
          "every reachable v1 state must preserve post-GST finality "
          "reachability");

  // Configuration 2: equal-weight 4-validator set {1, 1, 1, 1} (W = 4, B = 1,
  // Q = 3).
  ModelConfig equalWeightConfig{};
  equalWeightConfig.validators = {
      {1, false, -1},
      {1, false, -1},
      {1, false, -1},
      {1, true, 3},
  };
  equalWeightConfig.roundCount = 3;
  const auto equalReport =
      V1ConsensusFormalModel::exploreModel(equalWeightConfig);
  require(equalReport.configValid && equalReport.faultBoundHolds &&
              equalReport.firstViolation == InvariantViolation::NONE &&
              equalReport.postGstDeadlockStates == 0 &&
              equalReport.finalizedStates > 0,
          "equal-weight 4-validator model must pass all invariants and "
          "liveness checks");

  // Configuration 3: Sybil split-stake 5-validator set {2, 2, 2, 1, 1} where
  // Byzantine weight 2 is split across two identities (W = 8, B = 2, Q = 6).
  ModelConfig splitByzantineConfig{};
  splitByzantineConfig.validators = {
      {2, false, -2},
      {2, false, -2},
      {2, false, -2},
      {1, true, 3},
      {1, true, 3},
  };
  splitByzantineConfig.roundCount = 3;
  splitByzantineConfig.enableInvalidBlockProposals = false;
  const auto splitReport =
      V1ConsensusFormalModel::exploreModel(splitByzantineConfig);
  require(splitReport.configValid && splitReport.faultBoundHolds &&
              splitReport.firstViolation == InvariantViolation::NONE &&
              splitReport.postGstDeadlockStates == 0 &&
              splitReport.finalizedStates > 0,
          "splitting Byzantine stake across multiple keys cannot break v1 "
          "safety or liveness");
}

void testStepByStepHigherPrevoteQcUnlockAndReproposal() {
  // W = 7 (v0=2, v1=2, v2=2 honest; v3=1 Byzantine), Q = 5.
  ModelConfig config{};
  config.validators = {
      {2, false, 1},
      {2, false, -1},
      {2, false, -1},
      {1, true, 1},
  };
  config.roundCount = 3;

  auto stateOpt = V1ConsensusFormalModel::initialState(config);
  require(stateOpt.has_value(), "initial state must construct");
  auto state = *stateOpt;

  // Round 0: v0 proposes VALID_B1; v0, v1, and Byzantine v3 prevote VALID_B1
  // (weight 2 + 2 + 1 = 5 >= Q), while v2 times out and prevotes NIL.
  require(V1ConsensusFormalModel::honestPropose(state, config, 0,
                                                BlockId::VALID_B1),
          "v0 must propose VALID_B1 in round 0");
  const Proposal r0Proposal{0, 0, BlockId::VALID_B1, -1};
  require(
      V1ConsensusFormalModel::honestPrevoteProposal(state, config, 0,
                                                    r0Proposal) &&
          V1ConsensusFormalModel::honestPrevoteProposal(state, config, 1,
                                                        r0Proposal) &&
          V1ConsensusFormalModel::honestPrevoteTimeout(state, config, 2) &&
          V1ConsensusFormalModel::byzantineVote(state, config, 3, 0, false,
                                                BlockId::VALID_B1),
      "round 0 prevotes must form a PREVOTE QC for VALID_B1");
  require(V1ConsensusFormalModel::hasPrevoteQc(state, config, 0,
                                               BlockId::VALID_B1),
          "VALID_B1 must have a round-0 PREVOTE QC");

  // Only v0 sees the round-0 PREVOTE QC in time and locks on (VALID_B1, 0);
  // v1 and v2 time out in PREVOTE and precommit NIL.
  require(
      V1ConsensusFormalModel::honestLockAndPrecommit(state, config, 0,
                                                     BlockId::VALID_B1) &&
          V1ConsensusFormalModel::honestPrecommitNil(state, config, 1) &&
          V1ConsensusFormalModel::honestPrecommitNil(state, config, 2),
      "v0 locks on VALID_B1 while v1 and v2 precommit NIL");
  require(!V1ConsensusFormalModel::hasPrecommitQc(state, config, 0,
                                                  BlockId::VALID_B1),
          "no PRECOMMIT QC formed in round 0");
  require(state.validators[0].lockedValue == BlockId::VALID_B1 &&
              state.validators[0].lockedRound == 0 &&
              state.validators[1].lockedValue == BlockId::NIL &&
              state.validators[2].lockedValue == BlockId::NIL,
          "only v0 holds a round-0 lock on VALID_B1");

  // Advance all honest validators to round 1.
  for (std::size_t i = 0; i < 3; ++i) {
    require(V1ConsensusFormalModel::honestAdvanceRound(state, config, i, 1),
            "honest validators must advance to round 1");
  }

  // Round 1: Byzantine proposer v3 proposes VALID_B2 with validRound = -1 and
  // also attempts an invalid block proposal INVALID_BAD.
  require(
      V1ConsensusFormalModel::byzantinePropose(state, config, 3, 1,
                                               BlockId::VALID_B2, -1) &&
          V1ConsensusFormalModel::byzantinePropose(state, config, 3, 1,
                                                   BlockId::INVALID_BAD, -1),
      "Byzantine leader proposes VALID_B2 and INVALID_BAD in round 1");
  const Proposal r1ValidProposal{1, 3, BlockId::VALID_B2, -1};
  const Proposal r1InvalidProposal{1, 3, BlockId::INVALID_BAD, -1};

  // No honest validator can prevote INVALID_BAD.
  require(!V1ConsensusFormalModel::canHonestPrevoteBlock(state, config, 1,
                                                         r1InvalidProposal),
          "honest validators must reject invalid block proposals");

  // v0 is locked on (VALID_B1, 0), so on seeing r1ValidProposal (validRound=-1)
  // v0 prevotes NIL; unlocked v1 and v2 prevote VALID_B2, and v3 prevotes
  // VALID_B2 (weight 2 + 2 + 1 = 5 >= Q).
  require(
      V1ConsensusFormalModel::honestPrevoteProposal(state, config, 0,
                                                    r1ValidProposal) &&
          V1ConsensusFormalModel::honestPrevoteProposal(state, config, 1,
                                                        r1ValidProposal) &&
          V1ConsensusFormalModel::honestPrevoteProposal(state, config, 2,
                                                        r1ValidProposal) &&
          V1ConsensusFormalModel::byzantineVote(state, config, 3, 1, false,
                                                BlockId::VALID_B2),
      "round 1 prevotes must execute");
  require(state.validators[0].persistedPrevote[1] == BlockId::NIL &&
              V1ConsensusFormalModel::hasPrevoteQc(state, config, 1,
                                                   BlockId::VALID_B2),
          "v0 prevoted NIL while v1, v2, v3 formed a round-1 PREVOTE QC for "
          "VALID_B2");

  // v1 and v2 lock on (VALID_B2, 1), while v0 precommits NIL and v3 withholds
  // its precommit so round 1 also fails to reach a PRECOMMIT QC (weight 4 < 5).
  require(
      V1ConsensusFormalModel::honestPrecommitNil(state, config, 0) &&
          V1ConsensusFormalModel::honestLockAndPrecommit(state, config, 1,
                                                         BlockId::VALID_B2) &&
          V1ConsensusFormalModel::honestLockAndPrecommit(state, config, 2,
                                                         BlockId::VALID_B2),
      "v1 and v2 lock on VALID_B2 in round 1 while v0 stays locked on "
      "VALID_B1");
  require(!V1ConsensusFormalModel::hasPrecommitQc(state, config, 1,
                                                  BlockId::VALID_B2),
          "withheld Byzantine precommit prevents round-1 finality");

  // Advance all honest validators to round 2 (post-GST, v3 silent).
  for (std::size_t i = 0; i < 3; ++i) {
    require(V1ConsensusFormalModel::honestAdvanceRound(state, config, i, 2),
            "honest validators must advance to round 2");
  }

  // Honest proposer v1 has validValue = VALID_B2, validRound = 1, and
  // re-proposes VALID_B2 with validRound = 1.
  require(V1ConsensusFormalModel::honestPropose(state, config, 1,
                                                BlockId::VALID_B1),
          "v1 must re-propose its validValue VALID_B2 with validRound = 1");
  const Proposal r2Proposal{2, 1, BlockId::VALID_B2, 1};
  require(
      V1ConsensusFormalModel::canHonestPrevoteBlock(state, config, 0,
                                                    r2Proposal),
      "v0 locked at round 0 must unlock for VALID_B2 justified by round-1 "
      "PREVOTE QC");

  for (std::size_t i = 0; i < 3; ++i) {
    require(V1ConsensusFormalModel::honestPrevoteProposal(state, config, i,
                                                          r2Proposal),
            "all honest validators must prevote VALID_B2 in round 2");
  }
  require(V1ConsensusFormalModel::hasPrevoteQc(state, config, 2,
                                               BlockId::VALID_B2),
          "honest validators alone form a round-2 PREVOTE QC");

  for (std::size_t i = 0; i < 3; ++i) {
    require(V1ConsensusFormalModel::honestLockAndPrecommit(state, config, i,
                                                           BlockId::VALID_B2),
            "all honest validators must precommit VALID_B2 in round 2");
  }
  require(V1ConsensusFormalModel::hasPrecommitQc(state, config, 2,
                                                 BlockId::VALID_B2),
          "honest precommits must form a round-2 PRECOMMIT QC");
  for (std::size_t i = 0; i < 3; ++i) {
    require(V1ConsensusFormalModel::honestFinalize(state, config, i, 2,
                                                   BlockId::VALID_B2),
            "all honest validators must finalize VALID_B2 in round 2");
  }
  require(V1ConsensusFormalModel::checkInvariants(state, config) ==
              InvariantViolation::NONE,
          "all invariants must hold after higher-round unlock and finality");
}

void testCounterexamplesForRoadmap41And42AndUnsafeUnlock() {
  // 1. Roadmap 4.1 (Part A): LEGACY_PRECOMMIT_QC_ONLY unlock rule deadlocks
  // when honest validators hold split locks from unfinalized PREVOTE QCs.
  ModelConfig legacyUnlockConfig{};
  legacyUnlockConfig.validators = {
      {2, false, 1},
      {2, false, -1},
      {2, false, -1},
      {1, true, 1},
  };
  legacyUnlockConfig.roundCount = 3;
  legacyUnlockConfig.unlockRule = UnlockRule::LEGACY_PRECOMMIT_QC_ONLY;
  legacyUnlockConfig.enableInvalidBlockProposals = false;
  legacyUnlockConfig.enableCrashRecovery = false;

  const auto legacyUnlockReport =
      V1ConsensusFormalModel::exploreModel(legacyUnlockConfig);
  require(legacyUnlockReport.configValid &&
              legacyUnlockReport.faultBoundHolds &&
              legacyUnlockReport.postGstDeadlockStates > 0 &&
              legacyUnlockReport.deadlockWitness.has_value(),
          "requiring a PRECOMMIT QC to unlock (Roadmap 4.1) must produce "
          "reachable post-GST deadlock states");

  // 2. Roadmap 4.1 (Part B): LEGACY_FRESH_BLOCK_ONLY reproposal rule deadlocks
  // when a quorum of honest weight is locked on B1 and future proposers only
  // propose fresh B2.
  ModelConfig legacyReproposeConfig{};
  legacyReproposeConfig.validators = {
      {3, false},
      {2, false},
      {2, false},
      {2, true},
  };
  legacyReproposeConfig.roundCount = 2;
  legacyReproposeConfig.reproposalRule =
      ReproposalRule::LEGACY_FRESH_BLOCK_ONLY;
  legacyReproposeConfig.enableInvalidBlockProposals = false;
  legacyReproposeConfig.enableCrashRecovery = false;

  const auto legacyReproposeReport =
      V1ConsensusFormalModel::exploreModel(legacyReproposeConfig);
  require(legacyReproposeReport.configValid &&
              legacyReproposeReport.faultBoundHolds &&
              legacyReproposeReport.postGstDeadlockStates > 0 &&
              legacyReproposeReport.deadlockWitness.has_value(),
          "ignoring validValue during re-proposal (Roadmap 4.1) must produce "
          "reachable post-GST deadlock states");

  // 3. Roadmap 4.2: LEGACY_NIL_PERSIST_AFTER_BROADCAST allows an honest
  // validator that crashes after broadcasting NIL to double-sign after restart.
  ModelConfig legacyPersistConfig{};
  legacyPersistConfig.validators = {
      {3, false},
      {2, false},
      {2, false},
      {2, true},
  };
  legacyPersistConfig.roundCount = 2;
  legacyPersistConfig.persistenceRule =
      PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST;
  legacyPersistConfig.enableInvalidBlockProposals = false;
  legacyPersistConfig.enableCrashRecovery = true;

  const auto legacyPersistReport =
      V1ConsensusFormalModel::exploreModel(legacyPersistConfig);
  require(legacyPersistReport.firstViolation ==
                  InvariantViolation::PERSISTED_BEFORE_EXPOSED ||
              legacyPersistReport.firstViolation ==
                  InvariantViolation::HONEST_VOTE_EXCLUSIVITY,
          "broadcasting NIL votes before durable persistence (Roadmap 4.2) "
          "must violate persistence and vote-exclusivity invariants");

  // Verify the exact two-step crash-and-double-vote transition on a state.
  auto crashState = *V1ConsensusFormalModel::initialState(legacyPersistConfig);
  require(V1ConsensusFormalModel::honestPropose(crashState, legacyPersistConfig,
                                                0, BlockId::VALID_B1),
          "round-0 proposal must succeed");
  require(V1ConsensusFormalModel::honestPrevoteTimeout(
              crashState, legacyPersistConfig, 1, true),
          "unpersisted NIL prevote broadcast must occur under legacy rule");
  require(V1ConsensusFormalModel::checkInvariants(crashState,
                                                  legacyPersistConfig) ==
              InvariantViolation::PERSISTED_BEFORE_EXPOSED,
          "unpersisted wire vote must immediately fail "
          "PersistedBeforeExposed");
  require(V1ConsensusFormalModel::honestCrashRestart(
              crashState, legacyPersistConfig, 1) &&
              V1ConsensusFormalModel::honestPrevoteProposal(
                  crashState, legacyPersistConfig, 1,
                  Proposal{0, 0, BlockId::VALID_B1, -1}),
          "restarted validator without persisted NIL vote signs conflicting "
          "block proposal");
  require(V1ConsensusFormalModel::checkInvariants(crashState,
                                                  legacyPersistConfig) ==
              InvariantViolation::HONEST_VOTE_EXCLUSIVITY,
          "double-signing after crash recovery must fail "
          "HonestVoteExclusivity");

  // 4. Unsafe unconditional unlock in higher rounds violates LockMonotonicity
  // and Agreement under 3B < W.
  ModelConfig unsafeUnlockConfig{};
  unsafeUnlockConfig.validators = {
      {3, false, 1},
      {2, false, -1},
      {2, false, -1},
      {2, true, 1},
  };
  unsafeUnlockConfig.roundCount = 2;
  unsafeUnlockConfig.unlockRule =
      UnlockRule::UNSAFE_UNCONDITIONAL_HIGHER_ROUND;
  unsafeUnlockConfig.enableInvalidBlockProposals = false;
  unsafeUnlockConfig.enableCrashRecovery = false;

  const auto unsafeUnlockReport =
      V1ConsensusFormalModel::exploreModel(unsafeUnlockConfig);
  require(unsafeUnlockReport.firstViolation ==
                  InvariantViolation::AGREEMENT ||
              unsafeUnlockReport.firstViolation ==
                  InvariantViolation::LOCK_MONOTONICITY,
          "unlocking without a higher-round PREVOTE QC must violate safety");

  // 5. Fault-bound violation (3B >= W) with accountable quorum intersection:
  // W = 7 (v0=2, v1=2 honest; v2=3 Byzantine), Q = 5, 2Q - W = 3.
  ModelConfig overFaultBoundConfig{};
  overFaultBoundConfig.validators = {
      {2, false},
      {2, false},
      {3, true},
  };
  overFaultBoundConfig.roundCount = 4;
  require(!V1ConsensusFormalModel::faultBoundHolds(7, 3),
          "3B = 9 >= W = 7 must violate the fault bound");

  auto byzState = *V1ConsensusFormalModel::initialState(overFaultBoundConfig);
  require(
      V1ConsensusFormalModel::byzantinePropose(byzState, overFaultBoundConfig,
                                               2, 0, BlockId::VALID_B1, -1) &&
          V1ConsensusFormalModel::honestPrevoteProposal(
              byzState, overFaultBoundConfig, 0,
              Proposal{0, 2, BlockId::VALID_B1, -1}) &&
          V1ConsensusFormalModel::honestPrevoteTimeout(
              byzState, overFaultBoundConfig, 1) &&
          V1ConsensusFormalModel::byzantineVote(byzState, overFaultBoundConfig,
                                                2, 0, false,
                                                BlockId::VALID_B1) &&
          V1ConsensusFormalModel::honestLockAndPrecommit(
              byzState, overFaultBoundConfig, 0, BlockId::VALID_B1) &&
          V1ConsensusFormalModel::honestPrecommitNil(
              byzState, overFaultBoundConfig, 1) &&
          V1ConsensusFormalModel::byzantineVote(byzState, overFaultBoundConfig,
                                                2, 0, true, BlockId::VALID_B1),
      "partition 1 (v0 + v2) certifies VALID_B1 in round 0");
  require(V1ConsensusFormalModel::hasPrecommitQc(byzState, overFaultBoundConfig,
                                                 0, BlockId::VALID_B1),
          "round 0 PRECOMMIT QC for VALID_B1 must form");

  // The Byzantine ID's next slot is round 3, after one whole cycle.
  require(
      V1ConsensusFormalModel::honestAdvanceRound(byzState, overFaultBoundConfig,
                                                 0, 3) &&
          V1ConsensusFormalModel::honestAdvanceRound(
              byzState, overFaultBoundConfig, 1, 3) &&
          V1ConsensusFormalModel::byzantinePropose(
              byzState, overFaultBoundConfig, 2, 3, BlockId::VALID_B2, -1) &&
          V1ConsensusFormalModel::honestPrevoteProposal(
              byzState, overFaultBoundConfig, 0,
              Proposal{3, 2, BlockId::VALID_B2, -1}) &&
          V1ConsensusFormalModel::honestPrevoteProposal(
              byzState, overFaultBoundConfig, 1,
              Proposal{3, 2, BlockId::VALID_B2, -1}) &&
          V1ConsensusFormalModel::byzantineVote(byzState, overFaultBoundConfig,
                                                2, 3, false,
                                                BlockId::VALID_B2) &&
          V1ConsensusFormalModel::honestPrecommitNil(
              byzState, overFaultBoundConfig, 0) &&
          V1ConsensusFormalModel::honestLockAndPrecommit(
              byzState, overFaultBoundConfig, 1, BlockId::VALID_B2) &&
          V1ConsensusFormalModel::byzantineVote(byzState, overFaultBoundConfig,
                                                2, 3, true, BlockId::VALID_B2),
      "partition 2 (v1 + v2) certifies VALID_B2 in round 3");
  require(V1ConsensusFormalModel::hasPrecommitQc(byzState, overFaultBoundConfig,
                                                 3, BlockId::VALID_B2),
          "round 3 PRECOMMIT QC for VALID_B2 must form when 3B >= W");
  require(V1ConsensusFormalModel::conflictingPrecommitIntersectionWeight(
              byzState, overFaultBoundConfig, 0, BlockId::VALID_B1, 3,
              BlockId::VALID_B2) == 3 &&
              V1ConsensusFormalModel::minimumQuorumIntersection(7, 5) == 3,
          "conflicting PRECOMMIT QCs must intersect in >= 2Q - W slashable "
          "Byzantine weight");
  require(V1ConsensusFormalModel::checkInvariants(byzState,
                                                  overFaultBoundConfig) ==
              InvariantViolation::NONE,
          "AccountableConflict invariant must hold even when 3B >= W");
}

void testTlaSpecificationArtifactsPresent() {
  const std::string tla = nodo::test::readSpecFile("NodoConsensusV1.tla");
  const std::string cfg = nodo::test::readSpecFile("NodoConsensusV1.cfg");
  const std::string adr =
      nodo::test::readSpecFile("adr-0015-consensus-formal-model.md");

  for (const std::string_view token : {
           "MODULE NodoConsensusV1",
           "Order == Ranking(Weight, Priority)",
           "ProposerAt(Order,r)",
           "QuorumWeight == TotalWeight - ((TotalWeight - 1) \\div 3)",
           "CanHonestPrevoteBlock(u, p)",
           "HonestPropose(u, r, b)",
           "HonestPrevoteProposal(u, p)",
           "HonestLockAndPrecommit(u, b)",
           "HonestCrashRestart(u)",
           "Agreement ==",
           "Validity ==",
           "LockMonotonicity ==",
           "HonestVoteExclusivity ==",
           "PersistedBeforeExposed ==",
           "AccountableConflict ==",
       }) {
    require(tla.find(token) != std::string::npos,
            "NodoConsensusV1.tla is missing expected definition: " +
                std::string(token));
  }

  for (const std::string_view invariant : {
           "TypeOK",
           "Agreement",
           "Validity",
           "LockMonotonicity",
           "HonestVoteExclusivity",
           "PersistedBeforeExposed",
           "AccountableConflict",
       }) {
    require(cfg.find(invariant) != std::string::npos,
            "NodoConsensusV1.cfg is missing invariant: " +
                std::string(invariant));
  }

  require(adr.find("NodoConsensusV1.tla") != std::string::npos &&
              adr.find("V1ConsensusFormalModel") != std::string::npos,
          "ADR 0015 must cross-reference both the TLA+ module and C++ model "
          "checker");
}

} // namespace

int main() {
  try {
    testQuorumAndConfigurationBoundaries();
    testDerivedProposerOrder();
    testExhaustiveV1SafetyValidityAndLiveness();
    testStepByStepHigherPrevoteQcUnlockAndReproposal();
    testCounterexamplesForRoadmap41And42AndUnsafeUnlock();
    testTlaSpecificationArtifactsPresent();
    std::cout << "V1 consensus formal model tests passed.\n";
  } catch (const std::exception &error) {
    std::cerr << "V1 consensus formal model tests failed: " << error.what()
              << '\n';
    return 1;
  }
  return 0;
}
