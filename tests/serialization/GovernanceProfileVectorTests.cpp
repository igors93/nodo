#include "../common/HashTestSupport.hpp"
#include "../common/VectorFile.hpp"

#include "consensus/SignedProposalHeader.hpp"
#include "core/StateRootCalculator.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "economics/GovernanceApprovalBridge.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/ProtocolDomainCodec.hpp"

#include <iostream>
#include <stdexcept>

namespace {
using namespace nodo;
using test::require;
using test::testHash;
using Governance = node::GovernanceExecutor;
constexpr std::int64_t time0 = 1900000000;
constexpr std::uint64_t weight = 4000000;

std::string raw(const test::VectorRecord &v, const std::string &field) {
  const auto bytes = v.bytes(field);
  return {bytes.begin(), bytes.end()};
}

template<class Read>
void rejects(Read read, const std::string &message) {
  try {
    read();
  } catch (const std::exception &) {
    return;
  }
  throw std::runtime_error(message);
}

void execute(const test::VectorRecord &v, bool old, const std::string &owner,
             core::AccountStateView &accounts) {
  const auto code = v.number("outcome");
  const auto payload = raw(v, "payload");
  const auto id = testHash("proposal-49");
  std::string reason;
  auto state = old ? Governance::historical() : Governance{};
  auto other = old ? Governance{} : Governance::historical();
  require(!other.submitProposal(id, owner, payload, 1, time0, weight, reason),
          "wrong proposal profile accepted");
  require(state.submitProposal(id, owner, payload, 1, time0, weight, reason), reason);
  if (code >= 2) {
    const auto choice = code == 2 ? core::GovernanceVoteChoice::NO
                                  : core::GovernanceVoteChoice::YES;
    require(state.castVote(id, owner, choice, weight, 1, time0, testHash("vote"), reason), reason);
  }
  if (code) state.advanceToHeight(2, time0 + 1, nullptr, 3);
  if (code == 5) state.advanceToHeight(3, time0 + 2, nullptr, 3);
  if (code == 7) {
    const auto record = node::GovernanceLifecycleRecordBuilder::buildDecided(
        state.proposalSnapshot(id));
    require(record.has_value(), "missing treasury decision");
    const auto approval = economics::GovernanceApprovalBridge::
        produceTreasuryApprovalFromVerifiedLifecycle(*record);
    require(approval.isAccepted(), approval.reason());
    const auto limit = utils::Amount::fromRawUnits(100);
    const economics::TreasuryPolicy policy("vector", limit, limit, 3, true, false);
    const auto result = state.executeQueuedTreasuryProposal(
        id, 5, time0 + 4, policy, approval.treasuryApproval(), accounts);
    require(result.applied, result.reason);
  }
  require(state.encode() == raw(v, "governance"), "execution disagrees with vector " +
          std::to_string(code) + " profile " + v.text("profile"));
}

void checkVectors() {
  const test::VectorFile file(test::readSpecFile("governance-profile-vectors.json"));
  const auto &context = file.section("context", 1).front();
  const auto &rows = file.section("states", 16);
  const auto &owner = rows.front().text("owner");
  core::AccountStateView initial;
  require(initial.putAccount(core::AccountState(owner, utils::Amount::fromRawUnits(900), 0)) &&
          initial.putAccount(core::AccountState(node::ProtectionTreasury::TREASURY_ADDRESS,
                                                utils::Amount::fromRawUnits(100), 0)) &&
          initial.stateRoot().toHex() == context.text("account_root"), "account SMT root");
  node::ProtocolExecutionState state;
  state.supply = utils::Amount::fromRawUnits(1000);
  state.validators = core::ValidatorRegistry::decode(raw(context, "registry"));
  require(node::ValidatorWeightsDomainCodec::calculateRoot(state.validators).toHex()
              == context.text("validator_root"), "validator SMT root");
  const crypto::Bls12381SignatureProvider provider;
  for (const auto &v : rows) {
    const bool historical = v.number("profile") == 13;
    const auto bytes = raw(v, "governance");
    auto accounts = initial;
    execute(v, historical, owner, accounts);
    require(accounts.stateRoot().toHex() == v.text("account_root"), "post-execution account root");
    state.governance = historical ? Governance::decodeHistorical(bytes) : Governance::decode(bytes);
    state.staking = historical ? node::StakingRegistry::historical() : node::StakingRegistry{};
    require(state.governance.encode() == bytes &&
            state.governance.digestLegacy().toHex() == v.text("digest"), "governance digest");
    const auto domains = historical ? node::ProtocolDomainCodec::encodeState(state)
                                    : node::ProtocolDomainCodec::encodeHistoricalProjection(state);
    const auto root = core::StateRootCalculator::calculateProtocolStateRoot(accounts, domains);
    require(root && root->toHex() == v.text("state_root"), "complete state root");
    const auto header = consensus::SignedProposalHeader::decode(raw(v, "signed_header"));
    require(header.header.stateRoot == root && header.signingPayload() == raw(v, "preimage") &&
            header.verify(owner, state.validators, crypto::CryptoPolicy::developmentPolicy(), provider),
            "independently signed state commitment");
    auto changed = header;
    changed.header.stateRoot = testHash("wrong");
    require(!changed.verify(owner, state.validators, crypto::CryptoPolicy::developmentPolicy(), provider),
            "altered state root passed signature validation");
    if (historical) {
      rejects([&] { node::ProtocolDomainCodec::decodeState(domains); }, "silent downgrade");
      auto migrated = node::ProtocolDomainCodec::decodeHistorical(domains);
      migrated.governance.activateTypedEncoding();
      rejects([&] { node::ProtocolDomainCodec::encodeState(migrated); }, "mixed profiles");
      migrated.staking.activateTypedEncoding();
      const auto &expected = rows.at(8 + v.number("outcome"));
      require(migrated.governance.encode() == raw(expected, "governance") &&
              core::StateRootCalculator::calculateProtocolStateRoot(accounts,
                  node::ProtocolDomainCodec::encodeHistoricalProjection(migrated))->toHex() == expected.text("state_root"),
              "projection must match independent typed encoding");
      rejects([&] { migrated.governance.activateTypedEncoding(); }, "repeat migration");
    } else {
      rejects([&] { node::ProtocolDomainCodec::decodeHistorical(domains); }, "wrong replay profile");
    }
  }
  auto altered = raw(rows.at(1), "governance");
  altered.at(altered.find("Voting period ended")) = 'v';
  rejects([&] { Governance::decodeHistorical(altered); }, "rewritten historical detail accepted");
  for (const auto &v : file.section("rejected", 8)) {
    rejects([&] { Governance::decode(raw(v, "governance")); }, "invalid outcome accepted");
  }
}
} // namespace

int main() {
  try {
    checkVectors();
    std::cout << "Verified governance execution, migration, roots and BLS headers.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
