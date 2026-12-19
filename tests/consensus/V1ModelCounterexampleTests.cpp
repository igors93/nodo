#include "../common/TestFramework.hpp"
#include "consensus/V1ConsensusFormalModel.hpp"

#include <cstdint>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace {

using Model = nodo::consensus::V1ConsensusFormalModel;
using Config = Model::ModelConfig;
using Event = Model::Event;
using Kind = Model::Kind;
using Block = Model::BlockId;
using Violation = Model::InvariantViolation;
using nodo::test::require;

constexpr Block a = Model::fresh(0, Block::VALID_B1);
constexpr Block b = Model::fresh(1, Block::VALID_B2);

// A trace is an ordered list of API inputs. Even the negative controls start
// from initialState and obtain every lock and certificate by message delivery.
struct Trace {
  Config config;
  Model::State state;
  std::vector<Event> events;

  explicit Trace(const Config &cfg)
      : config(cfg), state(Model::initialState(cfg).value()) {}

  void take(const Event &e) {
    require(Model::apply(state, config, e),
            "disabled event " + std::to_string(events.size()) + " kind " +
                std::to_string(static_cast<unsigned>(e.kind)) + " actor " +
                std::to_string(e.actor) + " round " + std::to_string(e.round));
    events.push_back(e);
  }

  void replay(const std::vector<Event> &path) {
    for (const auto &e : path) {
      take(e);
    }
  }

  void verify(Violation expected = Violation::NONE) const {
    require(Model::checkInvariants(state, config) == expected,
            "unexpected invariant result after " + std::to_string(events.size()) +
                " events");
    Trace copy(config);
    copy.replay(events);
    require(copy.state == state, "counterexample must replay exactly");
  }

  void propose(std::size_t actor, std::uint8_t round, Block block,
               std::int8_t proof = -1) {
    require(state.proposer(round) == actor, "unexpected proposer slot");
    if (config.validators[actor].byzantine) {
      take({Kind::ByzantineProposal, actor, round, block, 0, proof});
    } else {
      take({Kind::SignProposal, actor, round, block, 0, proof});
      take({Kind::SendProposal, actor, round, block, 0, proof});
    }
  }

  void prevote(std::size_t actor, std::uint8_t round, Block block, Block target,
               std::int8_t proof = -1) {
    take({Kind::ReceiveProposal, actor, round, block, 0, proof});
    take({Kind::Prevote, actor, round, block, 0, proof});
    require(state.validators[actor].persistedPrevote[round] == target,
            "incorrect PREVOTE target");
    take({Kind::SendPrevote, actor, round, target});
  }

  void lock(std::size_t actor, std::uint8_t round, Block block) {
    take({Kind::ReceivePrevoteQc, actor, round, block});
    take({Kind::LockAndPrecommit, actor, round, block});
    take({Kind::SendPrecommit, actor, round, block});
  }

  void decide(std::size_t actor, std::uint8_t round, Block block) {
    take({Kind::ReceivePrecommitQc, actor, round, block});
    take({Kind::Decide, actor, round, block});
    require(state.validators[actor].decided == block &&
                state.validators[actor].decidedRound == round,
            "the validator must finalize the delivered certificate");
  }

  void timeout(std::size_t actor, std::uint8_t round, bool precommit) {
    take({precommit ? Kind::PrecommitTimeout : Kind::PrevoteTimeout, actor,
          round});
    take({precommit ? Kind::SendPrecommit : Kind::SendPrevote, actor, round,
          Block::NIL});
  }

  void advance(std::uint8_t round) {
    for (std::size_t i = 0; i < config.validators.size(); ++i) {
      if (!config.validators[i].byzantine) {
        take({Kind::Advance, i, round});
      }
    }
  }
};

// Compare both rules on the identical reachable prefix. Lack of a witness
// concerns this synchronized honest round with silent Byzantine validators.
Trace compareProgress(const Trace &prefix, const Config &legacy, Block value) {
  prefix.verify();
  const auto suffix = Model::postGstPath(prefix.state, prefix.config);
  require(suffix && !suffix->path.empty(), "V1 must produce an actual suffix");
  Trace normal = prefix;
  for (const auto &event : suffix->path) {
    normal.take(event);
    require(Model::checkInvariants(normal.state, normal.config) == Violation::NONE,
            "V1 recovery violated safety");
  }
  require(normal.state == suffix->finalState, "V1 suffix replay diverged");
  for (std::size_t i = 0; i < normal.config.validators.size(); ++i) {
    if (!normal.config.validators[i].byzantine) {
      require(normal.state.validators[i].decided == value,
              "V1 must decide the justified value at every honest validator");
    }
  }

  Trace control(legacy);
  control.replay(prefix.events);
  require(control.state == prefix.state, "the prefix must be identical");
  require(!Model::postGstPath(control.state, legacy),
          "the legacy rule cannot complete the same recovery round");
  return control;
}

void testPrecommitOnlyUnlock() {
  // W=7, B=1, Q=5. The two partitions learn successive PREVOTE proofs.
  Config cfg;
  cfg.validators = {{2, false, 1}, {2, false, -1}, {2, false, -1}, {1, true, 1}};
  cfg.roundCount = 3;
  Trace trace(cfg);
  trace.propose(0, 0, a);
  trace.prevote(0, 0, a, a);
  trace.prevote(1, 0, a, a);
  trace.timeout(2, 0, false);
  trace.take({Kind::ByzantinePrevote, 3, 0, a});
  trace.lock(0, 0, a);
  trace.timeout(1, 0, true);
  trace.timeout(2, 0, true);
  trace.advance(0);

  trace.propose(3, 1, b);
  trace.prevote(0, 1, b, Block::NIL);
  trace.prevote(1, 1, b, b);
  trace.prevote(2, 1, b, b);
  trace.take({Kind::ByzantinePrevote, 3, 1, b});
  trace.timeout(0, 1, true);
  trace.lock(1, 1, b);
  trace.lock(2, 1, b);
  trace.advance(1);
  require(trace.state.validators[0].lockedValue == a &&
              trace.state.validators[1].lockedValue == b &&
              trace.state.validators[2].lockedValue == b &&
              !Model::hasPrecommitQc(trace.state, cfg, 0, a) &&
              !Model::hasPrecommitQc(trace.state, cfg, 1, b),
          "split locks without finality");

  cfg.unlockRule = Model::UnlockRule::LEGACY_PRECOMMIT_QC_ONLY;
  auto legacy = compareProgress(trace, cfg, b);
  legacy.propose(1, 2, b, 1);
  legacy.prevote(0, 2, b, Block::NIL, 1);
  legacy.prevote(1, 2, b, b, 1);
  legacy.prevote(2, 2, b, b, 1);
  require(Model::prevoteSignerWeight(legacy.state, cfg, 2, b) == 4 &&
              !Model::hasPrevoteQc(legacy.state, cfg, 2, b),
          "requiring a PRECOMMIT proof leaves only four of five needed units");
  legacy.verify();
}

void testFreshOnlyProposer() {
  // W=9, B=2, Q=7. Only the first two validators see the proof in time.
  Config cfg;
  cfg.validators = {{3, false}, {2, false}, {2, false}, {2, true}};
  cfg.roundCount = 2;
  Trace trace(cfg);
  trace.propose(0, 0, a);
  for (std::size_t i = 0; i < 3; ++i) {
    trace.prevote(i, 0, a, a);
  }
  trace.lock(0, 0, a);
  trace.lock(1, 0, a);
  trace.timeout(2, 0, true);
  trace.advance(0);
  require(!Model::hasPrecommitQc(trace.state, cfg, 0, a) &&
              trace.state.validators[1].validValue == a,
          "the backup must hold a proof for an unfinalized value");

  cfg.reproposalRule = Model::ReproposalRule::LEGACY_FRESH_BLOCK_ONLY;
  auto legacy = compareProgress(trace, cfg, a);
  legacy.propose(1, 1, b);
  legacy.prevote(0, 1, b, Block::NIL);
  legacy.prevote(1, 1, b, Block::NIL);
  legacy.prevote(2, 1, b, b);
  require(Model::prevoteSignerWeight(legacy.state, cfg, 1, b) == 2 &&
              !Model::hasPrevoteQc(legacy.state, cfg, 1, b),
          "fresh proposal strands both locked voters");
  legacy.verify();
}

void testNilCrash(bool precommit) {
  Config cfg;
  cfg.validators = {{3, false}, {2, false}, {2, false}, {2, true}};
  cfg.roundCount = 2;
  Trace prefix(cfg);
  prefix.propose(0, 0, a);
  if (precommit) {
    for (std::size_t i = 0; i < 3; ++i) {
      prefix.prevote(i, 0, a, a);
    }
  }
  const Event timeout{precommit ? Kind::PrecommitTimeout : Kind::PrevoteTimeout,
                      1, 0};
  const Kind send = precommit ? Kind::SendPrecommit : Kind::SendPrevote;
  const Kind prepare = precommit ? Kind::LockAndPrecommit : Kind::Prevote;
  const auto recover = [&](Trace &trace) {
    trace.take({Kind::Crash, 1});
    trace.take({Kind::Restart, 1});
    trace.take({Kind::ReceiveProposal, 1, 0, a});
    if (precommit) {
      trace.take({Kind::ReceivePrevoteQc, 1, 0, a});
    }
  };

  Trace guarded = prefix;
  guarded.take(timeout);
  recover(guarded);
  const auto saved = guarded.state;
  require(!Model::apply(guarded.state, cfg, {prepare, 1, 0, a}) &&
              guarded.state == saved,
          "recovery must preserve the intended nil vote before exposure");
  guarded.take({send, 1, 0, Block::NIL});
  guarded.verify();

  cfg.persistenceRule = Model::PersistenceRule::LEGACY_NIL_PERSIST_AFTER_BROADCAST;
  Trace legacy(cfg);
  legacy.replay(prefix.events);
  legacy.take(timeout);
  legacy.verify(Violation::PERSISTED_BEFORE_EXPOSED);
  recover(legacy);
  legacy.take({prepare, 1, 0, a});
  legacy.take({send, 1, 0, a});
  const auto &v = legacy.state.validators[1];
  require((precommit ? v.wirePrecommits[0] : v.wirePrevotes[0]) ==
              (Model::targetMask(Block::NIL) | Model::targetMask(a)),
          "both contradictory votes must remain on the wire after restart");
  legacy.verify(Violation::HONEST_VOTE_EXCLUSIVITY);
}

void testUnsafeUnlock() {
  Config cfg;
  cfg.validators = {{3, false, 1}, {2, false, -1}, {2, false, -1}, {2, true, 1}};
  cfg.roundCount = 2;
  Trace prefix(cfg);
  prefix.propose(0, 0, a);
  for (std::size_t i = 0; i < 3; ++i) {
    prefix.prevote(i, 0, a, a);
  }
  for (std::size_t i = 0; i < 3; ++i) {
    prefix.lock(i, 0, a);
  }
  // Delay delivery of the first PRECOMMIT QC while the next proposer acts.
  require(Model::hasPrecommitQc(prefix.state, cfg, 0, a), "first PRECOMMIT QC");
  prefix.advance(0);
  prefix.propose(3, 1, b);
  Trace guarded = prefix;
  for (std::size_t i = 0; i < 3; ++i) {
    guarded.prevote(i, 1, b, Block::NIL);
  }
  guarded.verify();

  cfg.unlockRule = Model::UnlockRule::UNSAFE_UNCONDITIONAL_HIGHER_ROUND;
  Trace unsafe(cfg);
  unsafe.replay(prefix.events);
  for (std::size_t i = 0; i < 3; ++i) {
    unsafe.prevote(i, 1, b, b);
  }
  unsafe.verify(Violation::LOCK_MONOTONICITY);
  for (std::size_t i = 0; i < 3; ++i) {
    unsafe.lock(i, 1, b);
  }
  require(Model::hasPrecommitQc(unsafe.state, cfg, 0, a) &&
              Model::hasPrecommitQc(unsafe.state, cfg, 1, b),
          "unconditional unlock creates conflicting final certificates");
  unsafe.decide(0, 0, a);
  unsafe.decide(1, 1, b);
  unsafe.verify(Violation::AGREEMENT);
}

void testOverFaultBoundIntersection() {
  // W=7, B=3, Q=5. A single Byzantine signer intersects both coalitions.
  Config cfg;
  cfg.validators = {{2, false}, {2, false}, {3, true}};
  cfg.roundCount = 4;
  require(!Model::faultBoundHolds(7, 3) && Model::quorumThreshold(7) == 5,
          "this control deliberately exceeds the tolerated Byzantine weight");
  Trace trace(cfg);
  trace.propose(2, 0, a);
  trace.prevote(0, 0, a, a);
  trace.timeout(1, 0, false);
  trace.take({Kind::ByzantinePrevote, 2, 0, a});
  trace.lock(0, 0, a);
  trace.timeout(1, 0, true);
  trace.take({Kind::ByzantinePrecommit, 2, 0, a});
  trace.advance(0);
  for (std::uint8_t r = 1; r < 3; ++r) {
    for (std::size_t i = 0; i < 2; ++i) {
      trace.timeout(i, r, false);
      trace.timeout(i, r, true);
    }
    trace.advance(r);
  }
  constexpr Block other = Model::fresh(3, Block::VALID_B2);
  trace.propose(2, 3, other);
  trace.prevote(0, 3, other, Block::NIL);
  trace.prevote(1, 3, other, other);
  trace.take({Kind::ByzantinePrevote, 2, 3, other});
  trace.timeout(0, 3, true);
  trace.lock(1, 3, other);
  trace.take({Kind::ByzantinePrecommit, 2, 3, other});
  require(Model::hasPrecommitQc(trace.state, cfg, 0, a) &&
              Model::hasPrecommitQc(trace.state, cfg, 3, other) &&
              Model::conflictingPrecommitIntersectionWeight(
                  trace.state, cfg, 0, a, 3, other) == 3 &&
              Model::minimumQuorumIntersection(7, 5) == 3,
          "the two quorums intersect in exactly the Byzantine weight");
  trace.decide(0, 0, a);
  trace.decide(1, 3, other);
  // The intersection bound still applies outside the safety assumption.
  // These signatures in different rounds alone do not prove a double vote.
  trace.verify();
}

} // namespace

int main() {
  try {
    testPrecommitOnlyUnlock();
    testFreshOnlyProposer();
    testNilCrash(false);
    testNilCrash(true);
    testUnsafeUnlock();
    testOverFaultBoundIntersection();
    std::cout << "V1 consensus counterexamples replayed.\n";
  } catch (const std::exception &error) {
    std::cerr << "V1 consensus counterexample failed: " << error.what() << '\n';
    return 1;
  }
  return 0;
}
