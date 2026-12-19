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
using Model = V1ConsensusFormalModel;
using Kind = Model::Kind;
using Event = Model::Event;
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
  require(!Model::apply(state, config, {Kind::SignProposal, 0, 0, BlockId::VALID_B1}),
          "a non-primary cannot propose at round zero");
  for (std::uint8_t r = 0; r < 3; ++r) {
    require(Model::apply(state, config, {Kind::PrevoteTimeout, 0, r}) &&
                Model::apply(state, config, {Kind::SendPrevote, 0, r, BlockId::NIL}) &&
                Model::apply(state, config, {Kind::PrecommitTimeout, 0, r}) &&
                Model::apply(state, config, {Kind::SendPrecommit, 0, r, BlockId::NIL}) &&
                Model::apply(state, config, {Kind::Advance, 0, r}) &&
                Model::apply(state, config, {Kind::Crash, 0}) &&
                Model::apply(state, config, {Kind::Restart, 0}) &&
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

void step(Model::State &s, const ModelConfig &c, Event e) {
  require(Model::apply(s, c, e), "expected enabled event " +
              std::to_string(static_cast<unsigned>(e.kind)));
  require(Model::checkInvariants(s, c) == InvariantViolation::NONE,
          "every intermediate state must satisfy all safety invariants");
}

void refuse(Model::State &s, const ModelConfig &c, Event e) {
  const auto before = s;
  require(!Model::apply(s, c, e) && before == s,
          "disabled event changed state or succeeded");
}

ModelConfig weighted() {
  ModelConfig config;
  config.validators = {{3, false, 0}, {2, false, -3}, {2, false, -3}, {2, true, 6}};
  config.roundCount = 3;
  return config;
}

constexpr auto A = BlockId::VALID_B1;
constexpr auto B = BlockId::VALID_B2;

// Same W=9, Q=7 adverse prefix as NodoConsensusRecoveryV1.cfg. Model indices
// are zero based here. The Byzantine primary is silent after the proposal.
Model::State recoveryPrefix(const ModelConfig &c) {
  auto s = *Model::initialState(c);
  step(s, c, {Kind::ByzantineProposal, 3, 0, A});
  refuse(s, c, {Kind::Prevote, 1, 0, A});
  for (auto i : {0U, 1U, 2U}) {
    step(s, c, {Kind::ReceiveProposal, i, 0, A});
    step(s, c, {Kind::Prevote, i, 0, A});
    step(s, c, {Kind::SendPrevote, i, 0, A});
  }
  require(Model::hasPrevoteQc(s, c, 0, A) &&
              !Model::knowsQc(s, c, 0, 0, A, false),
          "available weight is not local knowledge");
  refuse(s, c, {Kind::LockAndPrecommit, 0, 0, A});
  step(s, c, {Kind::ReceivePrevoteQc, 1, 0, A});
  step(s, c, {Kind::LockAndPrecommit, 1, 0, A});
  require(!s.validators[1].wirePrecommits[0], "unsigned network slot");
  step(s, c, {Kind::Crash, 1});
  refuse(s, c, {Kind::SendPrecommit, 1, 0, A});
  for (auto i : {0U, 2U}) {
    step(s, c, {Kind::PrecommitTimeout, i});
    step(s, c, {Kind::SendPrecommit, i, 0, BlockId::NIL});
    if (i == 0) {
      step(s, c, {Kind::Advance, i});
    }
  }
  require(s.validators[0].round == 1 && s.validators[2].round == 0 &&
              !s.validators[1].online && !Model::canReachPostGstFinality(s, c),
          "a staggered prefix is outside the synchronized cut");
  step(s, c, {Kind::Restart, 1});
  require(s.validators[1].lockedValue == A && s.validators[1].validValue == A &&
              s.validators[1].inbox == Model::Inbox{},
          "a crash clears fragments and restores the durable value and proof");
  refuse(s, c, {Kind::SendPrecommit, 1, 0, B});
  refuse(s, c, {Kind::PrecommitTimeout, 1});
  step(s, c, {Kind::SendPrecommit, 1, 0, A});
  require(!Model::hasPrecommitQc(s, c, 0, A), "round zero did not finalize");
  return s;
}

void testRecoveryAndExactWitness() {
  const auto c = weighted();
  auto s = recoveryPrefix(c);
  auto alternative = s;
  // In this branch the highest proof remains only with the honest holder.
  step(alternative, c, {Kind::Advance, 1});
  step(alternative, c, {Kind::Advance, 2});
  const auto relay = Model::postGstPath(alternative, c);
  require(relay && relay->path.front().kind == Kind::ReceivePrevoteQc &&
              relay->finalState.validators[0].decided == A,
          "an existing honest proof is explicitly relayed before proposing");

  step(s, c, {Kind::ReceivePrevoteQc, 0, 0, A});
  step(s, c, {Kind::Observe, 0, 0, A});
  require(s.validators[0].validRound == 0 && s.validators[0].lockedRound == -1 &&
              s.validators[0].persistedPrecommit[0] == BlockId::NIL,
          "a late proof cannot change an old lock or a durable nil vote");
  step(s, c, {Kind::Advance, 1});
  step(s, c, {Kind::Advance, 2});
  refuse(s, c, {Kind::SignProposal, 0, 1, Model::fresh(1, A)});
  refuse(s, c, {Kind::SignProposal, 0, 1, A});
  refuse(s, c, {Kind::SignProposal, 0, 1, B, 0, 0});
  refuse(s, c, {Kind::SignProposal, 0, 1, A, 0, 1});
  const auto original = s;
  const auto proof = Model::postGstPath(s, c);
  require(proof && s == original && proof->path.size() == 38,
          "a complete post-GST suffix must be returned without mutating the cut");
  auto missing = s;
  bool blocked = false;
  for (const auto &event : proof->path) {
    require(event.actor < 3 && event.round == 1 && event.block == A,
            "same header across rounds with no new Byzantine action");
    step(s, c, event);
    if (event.kind == Kind::ReceivePrecommit && event.actor == 2 && event.source == 0) {
      continue;
    }
    if (event.kind == Kind::Decide && event.actor == 2) {
      refuse(missing, c, event);
      blocked = true;
    } else {
      step(missing, c, event);
    }
  }
  require(blocked && s == proof->finalState &&
              Model::prevoteSignerWeight(s, c, 1, A) == 7 &&
              Model::precommitSignerWeight(s, c, 1, A) == 7,
          "replayed witness must include both authenticated quorums");
  for (auto i : {0U, 1U, 2U}) {
    require(s.validators[i].decided == A && s.validators[i].decidedRound == 1,
            "every honest validator must decide in the reproposal round");
  }
  // Old PC QC reaches the straggler only after it advances. Other decisions
  // and a global QC cannot act as a local decision.
  step(missing, c, {Kind::Advance, 2, 1});
  refuse(missing, c, {Kind::Decide, 2, 1, A});
  const auto catchup = Model::postGstPath(missing, c);
  require(catchup && catchup->path.size() == 2, "a final proof still needs delivery");
  for (const auto &event : catchup->path) {
    step(missing, c, event);
  }
  step(missing, c, {Kind::Crash, 2});
  step(missing, c, {Kind::Restart, 2});
  require(missing.validators[2].step == Step::DECIDED &&
              missing.validators[2].decided == A &&
              missing.validators[2].decidedRound == 1, "durable late decision");
  refuse(missing, c, {Kind::PrevoteTimeout, 2, 2});
}

void testIndependentInboxesAndCrashes() {
  auto c = weighted();
  c.validators = {{3, false}, {2, false}, {2, false}, {2, true}};
  auto s = *Model::initialState(c);
  step(s, c, {Kind::SignProposal, 0, 0, A});
  refuse(s, c, {Kind::ReceiveProposal, 2, 0, A});
  step(s, c, {Kind::Crash, 0});
  step(s, c, {Kind::Restart, 0});
  refuse(s, c, {Kind::SignProposal, 0, 0, B});
  step(s, c, {Kind::SendProposal, 0, 0, A});
  step(s, c, {Kind::ReceiveProposal, 1, 0, A});
  step(s, c, {Kind::Prevote, 1, 0, A});
  refuse(s, c, {Kind::ReceivePrevote, 0, 0, A, 1});
  step(s, c, {Kind::Crash, 1});
  step(s, c, {Kind::Restart, 1});
  refuse(s, c, {Kind::PrevoteTimeout, 1});
  step(s, c, {Kind::SendPrevote, 1, 0, A});
  auto other = s;
  step(s, c, {Kind::ReceivePrevote, 0, 0, A, 1});
  step(other, c, {Kind::ReceivePrevote, 2, 0, A, 1});
  require(Model::serializeStateKey(s) != Model::serializeStateKey(other),
          "different recipients are distinct reachable states");
  refuse(s, c, {Kind::ReceivePrevote, 0, 0, A, 1});
  refuse(s, c, {Kind::ReceivePrecommit, 0, 0, A, 1});
  refuse(s, c, {Kind::ReceivePrevoteQc, 0, 0, A});
  step(s, c, {Kind::Crash, 0});
  step(s, c, {Kind::Restart, 0});
  step(s, c, {Kind::ReceivePrevote, 0, 0, A, 1});
  step(s, c, {Kind::PrevoteTimeout, 2});
  step(s, c, {Kind::Crash, 2});
  step(s, c, {Kind::Restart, 2});
  refuse(s, c, {Kind::SendPrevote, 2, 0, A});
  step(s, c, {Kind::SendPrevote, 2, 0, BlockId::NIL});
  refuse(s, c, {Kind::Decide, 2, 0, BlockId::NIL});
}

void testBoundedExploration() {
  auto c = weighted();
  // A two-round asynchronous prefix. Full longer suffixes are separately
  // replayed above and checked by TLC. No depth frontier counts as a proof.
  c.roundCount = 2;
  c.maxDepth = 3;
  const auto report = Model::exploreModel(c);
  require(report.configValid && report.faultBoundHolds && report.totalWeight == 9 &&
              report.byzantineWeight == 2 && report.quorumWeight == 7 &&
              report.minQuorumIntersection == 5 && report.exploredStates == 7428 &&
              !report.stateLimitHit && report.maxDepthReached == c.maxDepth &&
              report.transitionCount == 19300 && report.depthFrontier == 6853 &&
              report.firstViolation == InvariantViolation::NONE,
          "check every event ordering through the declared prefix depth");
  std::cout << "Weighted depth-3 prefix: " << report.exploredStates << " states, "
            << report.transitionCount << " edges, " << report.depthFrontier << " frontier\n";

  c.maxExploredStates = 2;
  require(Model::exploreModel(c).stateLimitHit, "a truncated run cannot pass");
  c.maxExploredStates = 1000;
  c.persistenceRule = PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST;
  const auto broken = Model::exploreModel(c);
  require(broken.firstViolation == InvariantViolation::PERSISTED_BEFORE_EXPOSED &&
              !broken.counterexample.empty(), "a legacy failure needs a concrete path");
  auto replay = *Model::initialState(c);
  for (auto event : broken.counterexample) {
    require(Model::apply(replay, c, event), "replay the emitted counterexample");
  }
  require(replay == broken.violatingState, "counterexample must reproduce the violation");

  // Complete a whole graph with no depth restriction for one surviving
  // validator. This checks the closure and cut-off accounting independently.
  ModelConfig one;
  one.validators = {{1, false}};
  one.roundCount = 1;
  one.maxDepth = std::numeric_limits<std::size_t>::max();
  const auto complete = Model::exploreModel(one);
  require(complete.firstViolation == InvariantViolation::NONE && !complete.stateLimitHit &&
              !complete.depthFrontier && complete.exploredStates == 549 &&
              complete.transitionCount == 1897 && complete.finalizedStates == 66,
          "the small graph must exhaust with actual decisions");
  std::cout << "Singleton graph: " << complete.exploredStates << " states, "
            << complete.transitionCount << " edges, " << complete.finalizedStates
            << " decided states\n";
}

void testWeightedAndSplitStakeCuts() {
  const std::vector<std::vector<ValidatorSpec>> sets{
      weighted().validators,
      {{1, false, -1}, {1, false, -1}, {1, false, -1}, {1, true, 3}},
      {{2, false, -2}, {2, false, -2}, {2, false, -2}, {1, true, 3}, {1, true, 3}}};
  for (const auto &set : sets) {
    auto c = weighted();
    c.validators = set;
    auto s = *Model::initialState(c);
    for (std::uint8_t r = 0; r < c.roundCount; ++r) {
      if (!set[*s.proposer(r)].byzantine) {
        const auto witness = Model::postGstPath(s, c);
        require(witness && witness->path.front().block == Model::fresh(r, A),
                "a fresh value carries its own creation round");
        for (const auto &e : witness->path) {
          step(s, c, e);
        }
        break;
      }
      require(!Model::canReachPostGstFinality(s, c), "no hypothetical honest leader");
      for (auto i : {0U, 1U, 2U}) {
        step(s, c, {Kind::PrevoteTimeout, i, r});
        step(s, c, {Kind::SendPrevote, i, r, BlockId::NIL});
        step(s, c, {Kind::PrecommitTimeout, i, r});
        step(s, c, {Kind::SendPrecommit, i, r, BlockId::NIL});
        step(s, c, {Kind::Advance, i, r});
      }
    }
    require(s.validators[0].decided == Model::fresh(set.size() == 5 ? 2 : 1, A),
            "decision with silent Byzantine stake, including split identities");
  }
}

} // namespace

int main() {
  try {
    testQuorumAndConfigurationBoundaries();
    testDerivedProposerOrder();
    testBoundedExploration();
    testIndependentInboxesAndCrashes();
    testRecoveryAndExactWitness();
    testWeightedAndSplitStakeCuts();
    std::cout << "V1 bounded consensus checks passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
