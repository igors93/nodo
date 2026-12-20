#include "../common/TestFramework.hpp"

#include "config/NetworkParameters.hpp"
#include "consensus/ValidatorPenaltyApplication.hpp"
#include "core/DomainTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/KeyPair.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/StakingRegistry.hpp"
#include "node/ValidatorSetSchedule.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace nodo;
using Tree = core::DomainTree;
using Amount = utils::Amount;
using crypto::sha256;
using test::require;
constexpr auto now = 1'900'000'000;

template <class Action> void reject(Action action) {
  try {
    action();
  } catch (const std::exception &) {
    return;
  }
  throw std::logic_error("Accepted corrupt or incompatible domain data.");
}

template <class State> Tree rebuild(const State &state) {
  Tree tree;
  state.updateTree(tree, nullptr);
  return tree;
}

// A full codec round trip creates a fresh set of independent persistent maps.
// Compare its rows to the path-copied version, including rows that were removed.
template <class State> void compare(const State &before, const State &after, Tree &tree) {
  const auto prior = tree;
  const auto expected = State::decode(after.encode());
  after.updateTree(tree, &before);
  require(tree.root() == rebuild(expected).root() &&
              State::fromTree(tree).encode() == after.encode() &&
              State::fromTree(prior).encode() == before.encode(),
          "Incremental, full and restored domain states disagree.");
}

template <class State> void checkRow(const Tree &tree, const std::string &key) {
  const auto *value = tree.get(key);
  require(value && Tree::verify(key, *value, tree.root(), tree.prove(key)),
          "Missing or invalid proof for a domain row.");
  auto altered = tree;
  altered.set(key, *value + "x");
  reject([&] { State::fromTree(altered); });
  altered = tree;
  altered.erase(key);
  altered.set(key + "x", *value);
  reject([&] { State::fromTree(altered); });
}

void stakeTree() {
  using State = node::StakingRegistry;
  const Amount principal{2'000'000};
  auto stake = State::backed();
  const auto id = config::GenesisStakeLot::deriveId("owner", "one", principal);
  stake.seedGenesis("owner", "one", principal, id);
  auto tree = rebuild(stake);
  checkRow<State>(tree, "L" + id.toBytes());
  const auto prior = stake;
  stake.deposit("delegate", "one", Amount{70}, 1, false, sha256("deposit"));
  stake.deposit("delegate", "one", Amount{10}, 1, true, sha256("top-up"));
  compare(prior, stake, tree);
  checkRow<State>(tree, "P" + State::stakePositionId("delegate", "one").toBytes());
  auto gap = tree;
  gap.erase("E" + std::string(8, '\0'));
  reject([&] { State::fromTree(gap); });
  const auto next = stake;
  const auto activation = node::ValidatorSetSchedule::activationHeight(1);
  require(stake.activatePending(activation), "Expected stake activation.");
  stake.rotateValidatorAddress("one", "two", "owner", activation, sha256("rotation"));
  compare(next, stake, tree);
  checkRow<State>(tree, "Atwo");
  require(!tree.get("Aone"), "Retired validator account survived rotation.");
  reject([&] { rebuild(State::historical()); });
}

void validatorsAndPenalties() {
  using State = core::ValidatorRegistry;
  State registry;
  const auto key = crypto::KeyPair::createDeterministicBls12381KeyPair("tree-validator");
  const auto address = key.address().value();
  const core::ValidatorRegistrationRecord record(address, key, 1, "metadata", now);
  require(registry.registerValidator(record, 2'000'000, "owner").success(),
          "Failed validator registration.");
  auto tree = rebuild(registry);
  checkRow<State>(tree, address);
  auto old = registry;
  require(registry.updateStake(address, 1'900'000, now + 1).success(), "Failed stake update.");
  compare(old, registry, tree);

  using Ledger = consensus::ValidatorPenaltyLedger;
  Ledger ledger;
  const consensus::ValidatorPenaltyPolicy policy(3000, 5000, 20, false);
  auto penalties = rebuild(ledger);
  for (const auto &label : {"middle", "last", "first"}) {
    const consensus::SlashingEvidenceRecord evidence(
        sha256(label), consensus::SlashingEvidenceType::DOUBLE_VOTE, address,
        sha256(std::string("payload-") + label), consensus::SlashingEvidenceSeverity::SLASHABLE, now);
    const auto decision = consensus::ValidatorPenaltyDecision::create(evidence, policy, now);
    const auto before = ledger;
    require(ledger.applyDecision(decision).applied(), "Failed penalty application.");
    compare(before, ledger, penalties);
    checkRow<Ledger>(penalties, decision.penaltyId().toBytes());
  }
  const auto generation = std::make_shared<const int>(1);
  std::string pages;
  const auto root = penalties.persist(generation, [&](std::string_view bytes) {
    const Tree::Page page{pages.size(), static_cast<std::uint32_t>(bytes.size()), sha256(bytes)};
    pages.append(bytes);
    return page;
  });
  const auto cold = Tree::restore(generation, root, [&](const auto &page) {
    return pages.substr(page.offset, page.size);
  });
  require(Ledger::fromTree(cold).encode() == ledger.encode(),
          "Cold traversal lost a penalty when releasing a page.");
}

node::GovernanceExecutor proposal(const crypto::Hash256 &id, std::uint64_t weight) {
  node::GovernanceExecutor state;
  std::string reason;
  const auto payload = core::GovernanceProposalPayload::parameterChange(
      core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 250, 20, 0, 1);
  require(state.submitProposal(id, "owner", payload.encode(), 1, now, weight, reason),
          "Failed proposal submission.");
  return state;
}

void governanceTree() {
  using State = node::GovernanceExecutor;
  const auto id = sha256("parameter");
  auto governance = proposal(id, 2);
  auto tree = rebuild(governance);
  checkRow<State>(tree, "P" + id.toBytes());
  const auto before = governance;
  std::string reason;
  require(!governance.castVote(id, std::string(Tree::kMaxKeyBytes - 32, 'x'),
                               core::GovernanceVoteChoice::YES, 1, 1, now, sha256("x"), reason) &&
              !governance.castVote(id, "v2", static_cast<core::GovernanceVoteChoice>(3),
                                   1, 1, now, sha256("v2"), reason) &&
              governance.sharesWith(before) && governance.digest() == before.digest(),
          "An invalid ballot changed the persistent proposal or its commitment.");
  for (const auto &validator : {"v2", "v1"})
    require(governance.castVote(id, validator, core::GovernanceVoteChoice::YES,
                                1, 1, now, sha256(validator), reason), "Failed vote.");
  compare(before, governance, tree);
  require(tree.size() == 3 && governance.digest() ==
              crypto::taggedHash("GOVERNANCE-STATE", tree.summary("governance")),
          "Governance evidence diverged from the incremental domain.");
  checkRow<State>(tree, "V" + id.toBytes() + "v1");
  auto detached = tree;
  detached.erase("P" + id.toBytes());
  reject([&] { State::fromTree(detached); });
  const auto voted = governance;
  governance.advanceToHeight(2, now + 1);
  compare(voted, governance, tree);
  checkRow<State>(tree, "Q" + std::string(8, '\0'));
  const auto queued = State::fromTree(tree);
  governance = queued;
  require(governance.advanceToHeight(20, now + 20) == 1, "Parameter was not activated.");
  compare(queued, governance, tree);
  checkRow<State>(tree, "A" + std::string(8, '\0'));
  require(!tree.get("Q" + std::string(8, '\0')), "Pending parameter survived activation.");
  auto historical = State::historical();
  require(historical.digestLegacy() == historical.digest(), "Historical digest changed.");
  reject([&] { rebuild(historical); });
}

void largeGovernanceTree() {
  // Long development labels exercise the object limit without creating
  // hundreds of thousands of signers. The persisted unit is one ballot.
  const auto id = sha256("large proposal");
  auto governance = proposal(id, 512);
  std::string reason;
  for (int i = 0; i < 512; ++i) {
    const auto label = std::string(32768, 'v') + std::to_string(i);
    require(governance.castVote(id, label, core::GovernanceVoteChoice::YES, 1, 1,
                                now, sha256(label), reason), "Failed large vote.");
  }
  const auto tree = rebuild(governance);
  require(tree.size() == 513 && tree.payloadBytes() > Tree::kMaxValueBytes &&
              tree.summary("governance").size() < 128,
          "The summary grew with a multi-object governance domain.");
  bool refused = false;
  try { (void)governance.encode(); } catch (const std::length_error &) { refused = true; }
  require(refused, "Writer published an unreadable single governance object.");
  reject([&] { (void)governance.encode(); });
  const auto recovered = node::GovernanceExecutor::fromTree(tree);
  require(recovered.digest() == governance.digest() && recovered.hasProposal(id) &&
              recovered.hasVote(id, std::string(32768, 'v') + "511"),
          "Large governance domain could not be restored row by row.");
}
} // namespace

int main() {
  try {
    stakeTree();
    validatorsAndPenalties();
    governanceTree();
    largeGovernanceTree();
    std::cout << "Execution domain rows, proofs and incremental commitments verified.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Execution domain trees failed. " << error.what() << '\n';
    return 1;
  }
}
