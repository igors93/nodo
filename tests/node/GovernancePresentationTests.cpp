#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"

#include "config/GenesisRegistry.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/Signer.hpp"
#include "economics/GovernanceLifecycleVerifier.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/GovernancePresentation.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ProtocolTransactionDomainExecutor.hpp"
#include "serialization/ObjectCodec.hpp"

#include <array>
#include <iostream>
#include <string>
#include <string_view>

namespace {
using namespace nodo;
using Payload = core::GovernanceProposalPayload;
using View = node::GovernancePresentation;
using Outcome = node::GovernanceOutcome;
using test::require;

struct Commitments {
  std::string action;
  std::string signingBytes;
  std::string signedTransaction;
  std::string domain;
  crypto::Hash256 stateRoot;
  bool operator==(const Commitments &) const = default;
};

Commitments execute(const Payload &payload, Outcome outcome, std::string_view localTitle) {
  const auto genesis = config::GenesisRegistry::get("localnet").genesis();
  auto state = node::ProtocolStateTransition::initialReplayState(genesis);
  auto &governance = state.execution.governance;
  const crypto::Ed25519SignatureProvider provider;
  const crypto::Signer signer(
      crypto::KeyPair::createDeterministicEd25519KeyPair("governance-ui-test"), provider);
  const auto transaction = core::TransactionBuilder::buildSignedGovernanceProposal(
      payload.encode(), utils::Amount::fromRawUnits(100), 1, 1900000000, signer,
      genesis.networkParameters().chainId());
  const auto id = transaction.id();
  std::string reason;
  require(governance.submitProposal(id, signer.address(), transaction.data(), 1,
                                    1900000000, 1, reason), "submit typed proposal");
  require(governance.castVote(id, "validator", core::GovernanceVoteChoice::YES,
                              1, 1, 1900000001, test::testHash("vote"), reason),
          "cast approval vote");
  governance.advanceToHeight(2, 1900000002, nullptr, 4);
  const auto root = [&] {
    return core::StateRootCalculator::calculateProtocolStateRoot(
        state.accounts, node::protocolExecutionDomains(state.execution)).value();
  };
  const auto bytes = governance.encode();
  const auto digest = governance.digest();
  const auto stateRoot = root();
  const auto restored = node::GovernanceExecutor::decode(bytes);
  const auto snapshot = restored.proposalSnapshot(id);
  require(snapshot.outcome == outcome && snapshot.payload.encode() == payload.encode(),
          "snapshot must recover the action and outcome");
  const auto detail = View::outcome(snapshot);
  const auto proposal = View::proposal(snapshot, localTitle);
  require(proposal.find(localTitle) != std::string::npos && proposal != View::proposal(snapshot),
          "a translated title must change the presentation");
  require(!detail.empty() && proposal.find(detail) != std::string::npos &&
              View::execution(snapshot).find(detail) != std::string::npos &&
              View::votes(snapshot).find("validator=validator") != std::string::npos,
          "all views must render from the same typed snapshot");
  require(bytes.find(detail) == std::string::npos &&
              bytes.find("display-only") == std::string::npos &&
              transaction.signingPayload().find("display-only") == std::string::npos,
          "presentation text must stay out of state and signatures");
  require(governance.encode() == bytes && restored.digest() == digest && root() == stateRoot,
          "rendering or restoring must preserve all commitments");
  if (outcome == Outcome::TREASURY_QUEUED) {
    require(snapshot.treasuryExecutableAtHeight == 6 && detail.find("6") != std::string::npos,
            "render the actual execution height");
    const auto lifecycle = node::GovernanceLifecycleRecordBuilder::buildDecided(snapshot);
    require(lifecycle && lifecycle->encode().find("display-only") == std::string::npos,
            "treasury lifecycle must not reuse the proposal title as a purpose");
    const auto &history = lifecycle->transitionHistory();
    require(history.size() == 5 && history[0].transitionBlock() == history[3].transitionBlock(),
            "exercise four lifecycle transitions at one height");
    for (std::size_t i = 1; i < history.size(); ++i) {
      require(history[i - 1].transitionId() < history[i].transitionId(),
              "typed transition IDs must sort in lifecycle order");
    }
  }
  return {payload.encode(), transaction.signingPayload(), transaction.encode(), bytes, stateRoot};
}

void testIndependentLabels() {
  const auto parameter = [](std::string_view label, std::uint64_t value) {
    return execute(Payload::parameterChange(core::GovernanceParameterTarget::MINIMUM_FEE_RAW,
                                            value, 2, 0, 1),
                   Outcome::PARAMETER_APPLIED, label);
  };
  const auto original = parameter("display-only fee", 201);
  require(original == parameter("display-only translation", 201),
          "changing the parameter label must preserve every commitment");
  const auto changed = parameter("display-only fee", 202);
  require(changed.stateRoot != original.stateRoot && changed.signingBytes != original.signingBytes,
          "changing a parameter value must change state and signed bytes");

  const auto payment = [](std::string_view label) {
    return execute(Payload::treasurySpend("recipient", 20, 0, 1),
                   Outcome::TREASURY_QUEUED, label);
  };
  require(payment("display-only grant") == payment("display-only renamed"),
          "treasury labels must not enter the signed action or decision");

  const auto motion = [](std::string_view label, std::string_view body) {
    return execute(Payload::motion(crypto::taggedHash("GOVERNANCE-MOTION", body), 0, 1),
                   Outcome::TEXT_RECORDED, label);
  };
  const auto result = motion("display-only title", "actual motion");
  require(result == motion("display-only renamed", "actual motion"),
          "text motion titles must not affect any commitment");
  const auto updated = motion("display-only title", "changed motion");
  require(result.signingBytes != updated.signingBytes &&
              result.stateRoot != updated.stateRoot &&
              result.action.find("actual motion") == std::string::npos,
          "the motion ID must commit to the substantive body without including it");
}

void testLifecyclePolicies() {
  using Builder = node::GovernanceLifecycleRecordBuilder;
  // Frozen kind 297: the treasury purpose was the title of the proposal.
  auto writer = serialization::beginObject(serialization::ObjectKind::GOVERNANCE_PROPOSE_DATA);
  writer.writeUInt8(1);
  writer.writeString("historical purpose");
  writer.writeString("historical body");
  for (const auto field : {1, 2, 1, 2, 2, 3}) writer.writeUInt64(field);
  writer.writeString("");
  writer.writeString("");
  writer.writeUInt64(0);
  serialization::writeAccount(writer, "recipient");
  writer.writeInt64(20);
  const auto historical = Payload::decodeHistorical(writer.byteString());
  const auto proposalId = crypto::sha256("lifecycle policy");
  // Python hashlib.sha256 over b"NODO/V1/GOVERNANCE/TRANSITION-ID\x00",
  // proposalId and either the length-prefixed legacy name or U8(1..7).
  constexpr std::array<std::string_view, 7> legacyIds{
      "24606d6918ccee6edb0eb1464cbcbaafb2757e1aff82bfefa2a7f1ae1a136f1f",
      "d311b03b126bd7c81b32c2ab6d77caa9bf3ce34f96857504fbe6ead11c7fd8c6",
      "3e671e69fa8cf48b8d5485e4cbb17c7ed6b5298cf78b8eb9ed0a9319ebb27066",
      "1a47aac553001b27b6edbeb9051f3a46b9766bad3d5ceafb092278ebf8257d1d",
      "ea4a1c7301083e8d72718f4f0259ca245a589c105c52f109a0e40ba029e476c2",
      "0ef3e1d28aea241ed1561030f6489cbfb4380cd782f39035a33c7a3a261162cf",
      "c3f988cc6226d4c9b28fb4c227e09fa40436af83b88d631351d863c37b4701d6"};
  constexpr std::array<std::string_view, 7> typedIds{
      "0bb2d40d74ff31edeb0a90c00fed0999a2c29cc1c8f1b7c0697cb4deab8eb7fe",
      "1000878c274ef59391c71892fa697fa587472bf5bcf5503e189a027664d317f7",
      "7e63f702df2edf02304ec5821cd157e377a27fb151d188a5f41c91d27bdf3aa6",
      "805f334a866fe9dc01a2bf093d9382babebad5741284f45cc31ecc51d2da439b",
      "a8d1ae784cd9415686eb66c349ab42c375e13b5a93dfde66d37f893d71b0467c",
      "d8e007677aa74ce5402d681c074eff33c9b81f90e724d76fd14e6fb8b98e658a",
      "df0158d3f942c2dd693e6f59ad9e01cf1e432b91b5c4a3be3bbd5245d5fff0f7"};
  for (bool legacy : {true, false}) {
    auto gov = legacy ? node::GovernanceExecutor::historical() : node::GovernanceExecutor{};
    const auto action = legacy ? historical : historical.typed();
    std::string reason;
    require(gov.submitProposal(proposalId, "proposer", action.encode(), 1, 1900000000, 1, reason),
            "submit versioned action");
    require(gov.castVote(proposalId, "validator", core::GovernanceVoteChoice::YES, 1, 2,
                         1900000001, test::testHash("vote"), reason),
            "vote on versioned action");
    gov.advanceToHeight(4, 1900000003, nullptr, 1);
    const auto restored = legacy ? node::GovernanceExecutor::decodeHistorical(gov.encode())
                                 : node::GovernanceExecutor::decode(gov.encode());
    const auto record = Builder::buildDecided(restored.proposalSnapshot(proposalId));
    require(record && record->governancePolicy().policyVersion() ==
                          (legacy ? "nodo-treasury-governance-v1" : "nodo-treasury-governance-v2"),
            "proposal profile must determine the lifecycle policy after reload");
    require((record->encode().find("historical purpose") != std::string::npos) == legacy,
            "preserve the historical purpose only when replaying the old format");
    const auto executed = Builder::buildExecuted(*record, 5);
    const auto &history = executed.transitionHistory();
    const auto &expected = legacy ? legacyIds : typedIds;
    require(history.size() == expected.size() &&
                economics::GovernanceLifecycleVerifier::verify(executed).verified(),
            "all seven treasury transitions must verify");
    for (std::size_t i = 0; i < history.size(); ++i) {
      require(history[i].transitionId().toHex() == expected[i],
              "lifecycle transition ID does not match independent vector");
    }
  }
}
} // namespace

int main() {
  try {
    testIndependentLabels();
    testLifecyclePolicies();
    std::cout << "Governance presentation tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << "\n";
    return 1;
  }
}
