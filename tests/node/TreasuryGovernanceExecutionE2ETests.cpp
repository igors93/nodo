// Single-process end-to-end test (roadmap item 4.2): a treasury-spend
// governance proposal is approved, automatically queued for execution as
// part of ordinary block finalization (no manual decision step), then
// actually moves funds only once an explicit, permissionless
// GOVERNANCE_EXECUTE transaction is finalized. The resulting finalized
// artifact carries real treasury execution evidence, and both `chain audit`
// and `governance audit` must pass after a completely fresh reload — the
// same reload path a node that synced from scratch would take.
//
// This drives the real RuntimeBlockPipeline/GovernanceExecutor/
// ProtocolTransactionDomainExecutor stack with a single bootstrap validator
// (see RuntimeBlockCanonicalCommitTests.cpp for the same single-process
// pattern); it does not need a multi-validator split vote to exercise the
// 2/3 approval bar, since a lone validator's YES vote already clears it.

#include "../common/HashTestSupport.hpp"
#include "../common/TestFramework.hpp"
#include "config/NetworkParameters.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "economics/GovernanceLifecycleVerifier.hpp"
#include "node/ChainAuditResult.hpp"
#include "node/ChainAuditor.hpp"
#include "node/CommittedEpochReports.hpp"
#include "node/EpochTreasuryReportStore.hpp"
#include "node/FinalizedBlockArtifactCodec.hpp"
#include "node/FinalizedBlockStore.hpp"
#include "node/GovernanceLifecycleRecordBuilder.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ProtectionTreasury.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeStateLoader.hpp"
#include "utils/Amount.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900000000LL;
const std::string kRecipient = "treasury-grant-recipient";
const std::string kFillerRecipient = "treasury-e2e-filler-recipient";
using nodo::test::require;

std::filesystem::path tempPath(const std::string &suffix) {
  return std::filesystem::temp_directory_path() /
         ("nodo-treasury-governance-execution-e2e-" + suffix);
}

void clean(const std::filesystem::path &path) {
  std::error_code error;
  std::filesystem::remove_all(path, error);
}

std::string readFile(const std::filesystem::path &path) {
  std::ifstream input(path, std::ios::in | std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(input)),
                     std::istreambuf_iterator<char>());
}

void writeFile(const std::filesystem::path &path, const std::string &contents) {
  std::ofstream output(path,
                       std::ios::out | std::ios::binary | std::ios::trunc);
  output << contents;
}

crypto::KeyPair validatorKey() {
  return crypto::KeyPair::createDeterministicBls12381KeyPair(
      "treasury-execution-e2e-validator");
}

crypto::KeyPair userKey() {
  return crypto::KeyPair::createDeterministicEd25519KeyPair(
      "treasury-execution-e2e-user");
}

config::GenesisConfig genesisConfig() {
  // The funded user account owns the bootstrap validator, matching how a
  // real validator separates its consensus (BLS) key from the regular
  // (Ed25519) identity that signs ordinary transactions like governance
  // votes on its behalf — the validator's own BLS key never signs mempool
  // transactions, only consensus votes and quorum certificates.
  return config::GenesisConfig(
      config::NetworkParameters::developmentLocal(), kTimestamp,
      {config::BootstrapValidatorConfig::funded(validatorKey(), 1, 1'000'000,
                                        "treasury-execution-e2e-validator",
                                        userKey().address().value())},
      {config::GenesisAccountConfig(userKey().address().value(),
                                    utils::Amount::fromRawUnits(1000000000000),
                                    0),
       config::GenesisAccountConfig(node::ProtectionTreasury::TREASURY_ADDRESS,
                                    utils::Amount::fromRawUnits(1'000), 0)},
      "treasury-execution-e2e-genesis");
}

crypto::Signer validatorSigner() {
  static const crypto::Bls12381SignatureProvider provider;
  return crypto::Signer(validatorKey(), provider);
}

crypto::Signer userSigner() {
  static const crypto::Ed25519SignatureProvider provider;
  return crypto::Signer(userKey(), provider);
}

p2p::PeerInfo localPeer() {
  return p2p::PeerInfo("treasury-execution-e2e-peer", "127.0.0.1:29996",
                       "nodo/test", 0, kTimestamp);
}

node::NodeRuntime startRuntime() {
  const node::NodeRuntimeStartResult started =
      node::NodeRuntimeFactory::startFromGenesis(
          node::NodeRuntimeConfig(genesisConfig(), localPeer(), 16));
  require(started.started(), "Runtime must start from genesis.");
  return started.runtime();
}

core::Transaction signedTransfer(const std::string &to, std::uint64_t nonce,
                                 std::int64_t timestamp) {
  return core::TransactionBuilder::buildSignedTransfer(
      core::TransactionBuildRequest(to, utils::Amount::fromRawUnits(1000),
                                    utils::Amount::fromRawUnits(10'000), nonce,
                                    timestamp),
      userSigner(), genesisConfig().networkParameters().chainId());
}

void admit(node::NodeRuntime &runtime, const core::Transaction &tx,
           std::int64_t timestamp,
           crypto::SecurityContext securityContext =
               crypto::SecurityContext::USER_TRANSACTION) {
  const auto result = runtime.mutableMempool().admitTransaction(
      tx, crypto::CryptoPolicy::developmentPolicy(), securityContext,
      timestamp);
  require(result.accepted(),
          "Transaction must enter the mempool: " + result.reason());
}

node::RuntimeBlockPipelineResult
produceBlock(node::NodeRuntime &runtime, std::int64_t timestamp,
             const node::NodeDataDirectoryConfig &directoryConfig) {
  const node::RuntimeBlockPipelineResult result =
      node::RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
          runtime, node::RuntimeBlockPipelineConfig(10, 1, 1, timestamp),
          validatorSigner(), &directoryConfig);
  require(result.finalized(), "Block must finalize: " + result.reason());
  return result;
}

// Drives a treasury-spend proposal from submission through approval,
// automatic queueing, and explicit execution across 5 real finalized blocks,
// persisting every one of them to directoryConfig. Returns the proposal id.
std::string runTreasuryExecutionScenario(
    node::NodeRuntime &runtime,
    const node::NodeDataDirectoryConfig &directoryConfig,
    utils::Amount spendAmount) {
  // Block 1: submit the treasury-spend proposal. Block finalization advances
  // governance state one height ahead of the block just finalized (so that
  // mempool admission for the next block sees an up-to-date view), so this
  // proposal (createdHeight=1, votingStartDelayBlocks=1) is already open for
  // voting as of height 2 the moment this block finalizes.
  const core::Transaction proposal =
      core::TransactionBuilder::buildSignedGovernanceProposal(
          core::GovernanceProposalPayload::treasurySpend(
              kRecipient,
              spendAmount.rawUnits(), /*votingStartDelayBlocks=*/1,
              /*votingPeriodBlocks=*/3)
              .encode(),
          utils::Amount::fromRawUnits(10'000), 1, kTimestamp + 1, userSigner(),
          genesisConfig().networkParameters().chainId());
  const std::string proposalId = proposal.id().toHex();
  admit(runtime, proposal, kTimestamp + 1);
  produceBlock(runtime, kTimestamp + 2, directoryConfig);
  require(runtime.governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
              node::GovernanceProposalStatus::ACTIVE,
          "Proposal must already be open for voting once its start height is "
          "reached by the block that decided it.");

  // Block 2: the sole validator's owner votes YES on its behalf, clearing
  // the 2/3 approval bar. The validator's own BLS consensus key never signs
  // mempool transactions — only its owner (an ordinary funded account) can.
  const core::GovernanceVotePayload votePayload(
      nodo::crypto::Hash256::parseHex(proposalId), validatorKey().address().value(),
      core::GovernanceVoteChoice::YES);
  const core::Transaction vote =
      core::TransactionBuilder::buildSignedGovernanceVote(
          nodo::crypto::Hash256::parseHex(proposalId), votePayload, utils::Amount::fromRawUnits(10'000), 2,
          kTimestamp + 3, userSigner(),
          genesisConfig().networkParameters().chainId());
  admit(runtime, vote, kTimestamp + 3);
  produceBlock(runtime, kTimestamp + 4, directoryConfig);

  // Block 3: filler — the voting period (ending at height 4) has not yet
  // fully elapsed.
  admit(runtime, signedTransfer(kFillerRecipient, 3, kTimestamp + 5),
        kTimestamp + 5);
  produceBlock(runtime, kTimestamp + 6, directoryConfig);
  require(runtime.governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
              node::GovernanceProposalStatus::ACTIVE,
          "Proposal must remain active through the end of its voting period.");

  // Block 4: filler — the voting period has now elapsed. The decision closes
  // automatically as part of ordinary block finalization (no manual action),
  // and the approved treasury spend is queued rather than executed.
  admit(runtime, signedTransfer(kFillerRecipient, 4, kTimestamp + 7),
        kTimestamp + 7);
  produceBlock(runtime, kTimestamp + 8, directoryConfig);
  require(runtime.governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
              node::GovernanceProposalStatus::QUEUED_FOR_EXECUTION,
          "A treasury spend approved by the required majority must be queued "
          "for explicit execution, not executed automatically.");

  // Block 5: anyone (here, the same funded user account) submits the
  // permissionless GOVERNANCE_EXECUTE transaction that actually moves funds.
  const core::Transaction execute =
      core::TransactionBuilder::buildSignedGovernanceExecute(
          nodo::crypto::Hash256::parseHex(proposalId), utils::Amount::fromRawUnits(10'000), 5, kTimestamp + 9,
          userSigner(), genesisConfig().networkParameters().chainId());
  admit(runtime, execute, kTimestamp + 9);
  produceBlock(runtime, kTimestamp + 10, directoryConfig);
  require(runtime.governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
              node::GovernanceProposalStatus::EXECUTED,
          "Governance execute transaction must move the proposal to EXECUTED.");

  return proposalId;
}

void testParentFeeChangesAcrossFinalizationAndRestart() {
  const auto path = tempPath("fee-history");
  clean(path);
  const node::NodeDataDirectoryConfig directory(path);
  const auto genesis = genesisConfig();
  const auto chainId = genesis.networkParameters().chainId();
  require(node::NodeDataDirectory::initialize(directory, genesis, localPeer(), kTimestamp + 1)
              .initialized(), "Cannot initialize fee governance history");
  auto runtime = startRuntime();
  const auto finalize = [&](const core::Transaction &tx, std::uint64_t fixed) {
    admit(runtime, tx, tx.timestamp());
    const auto block = produceBlock(runtime, tx.timestamp() + 1, directory).block();
    require(block.resources().feeBase == fixed && block.baseFeePerUnit() == 1,
            "Fee was applied retroactively or one block late");
    // Deliberately supply a different operator fee. Only the authenticated
    // parent can set the fixed component at each height.
    const auto replay = node::ProtocolStateTransition::replayToTip(
        genesis, runtime.blockchain(), 1234567);
    require(replay.stateRoot == block.stateRoot() && replay.receiptsRoot == block.receiptsRoot() &&
                replay.receipts.size() == 1 && replay.receipts[0].fee() == tx.fee(),
            "Full replay disagrees with the governed parent price");
    const auto reload = node::RuntimeStateLoader::loadFromDataDirectory(
        directory, genesis, localPeer(), true);
    require(reload.loaded(), reload.reason());
    require(reload.runtime().effectiveMinimumFeeRawUnits() == runtime.effectiveMinimumFeeRawUnits() &&
                reload.runtime().blockchain().tipHash() == block.hash(),
            "Restart lost an activation at the tip");
  };
  const auto change = [&](std::uint64_t first, std::uint64_t oldBase, std::uint64_t newBase) {
    const auto time = kTimestamp + static_cast<std::int64_t>(first * 2) - 1;
    const auto proposal = core::TransactionBuilder::buildSignedGovernanceProposal(
        core::GovernanceProposalPayload::parameterChange(
            core::GovernanceParameterTarget::MINIMUM_FEE_RAW, newBase, first + 2, 1, 1).encode(),
        utils::Amount::fromRawUnits(50000), first, time, userSigner(), chainId);
    finalize(proposal, oldBase);
    const core::GovernanceVotePayload vote(proposal.id(), validatorKey().address().value(),
                                           core::GovernanceVoteChoice::YES);
    finalize(core::TransactionBuilder::buildSignedGovernanceVote(
        proposal.id(), vote, utils::Amount::fromRawUnits(50000), first + 1, time + 2,
        userSigner(), chainId), oldBase);
    require(runtime.effectiveMinimumFeeRawUnits() == newBase, "Fee did not activate");
    finalize(core::TransactionBuilder::buildSignedTransfer(
        core::TransactionBuildRequest(kFillerRecipient, utils::Amount::fromRawUnits(1000),
            utils::Amount::fromRawUnits(newBase + 10000), first + 2, time + 4),
        userSigner(), chainId), newBase);
  };
  change(1, 0, 20000);
  change(4, 20000, 100);
  clean(path);
}

void testTreasurySpendApprovedExecutedAndAuditedAfterFreshReload() {
  const std::filesystem::path path = tempPath("main");
  clean(path);
  const node::NodeDataDirectoryConfig directoryConfig(path);
  require(node::NodeDataDirectory::initialize(directoryConfig, genesisConfig(),
                                              localPeer(), kTimestamp + 1)
              .initialized(),
          "Data directory must initialize.");

  node::NodeRuntime runtime = startRuntime();
  const utils::Amount spendAmount = utils::Amount::fromRawUnits(15);

  const utils::Amount treasuryBalanceBeforeExecution =
      runtime
          .cachedAccountStateAtTip(
              static_cast<std::int64_t>(runtime.effectiveMinimumFeeRawUnits()))
          .accountOrDefault(node::ProtectionTreasury::TREASURY_ADDRESS)
          .balance();

  const std::string proposalId =
      runTreasuryExecutionScenario(runtime, directoryConfig, spendAmount);

  const core::AccountStateView finalAccounts = runtime.cachedAccountStateAtTip(
      static_cast<std::int64_t>(runtime.effectiveMinimumFeeRawUnits()));
  require(finalAccounts.accountOrDefault(kRecipient).balance() == spendAmount,
          "Recipient must be credited with exactly the approved spend amount.");
  require(
      finalAccounts.accountOrDefault(node::ProtectionTreasury::TREASURY_ADDRESS).balance() +
          spendAmount == treasuryBalanceBeforeExecution,
      "The treasury must spend only its allocation and receive no transaction fees.");

  // A brand-new NodeRuntime reloaded purely from the persisted finalized
  // artifacts on disk is indistinguishable from a node that synced from
  // scratch: RuntimeStateLoader replays the canonical chain the same way
  // regardless of how the artifacts arrived.
  const node::RuntimeStateLoadResult reloaded =
      node::RuntimeStateLoader::loadFromDataDirectory(
          directoryConfig, genesisConfig(), localPeer(), /*retainLoadedArtifacts=*/true);
  require(reloaded.loaded(), "Fresh reload must succeed: " + reloaded.reason());
  require(reloaded.runtime().governanceExecutor().proposalStatus(nodo::crypto::Hash256::parseHex(proposalId)) ==
              node::GovernanceProposalStatus::EXECUTED,
          "Reloaded runtime must independently replay the same decision and "
          "execution.");
  require(reloaded.runtime()
                  .cachedAccountStateAtTip(static_cast<std::int64_t>(
                      reloaded.runtime().effectiveMinimumFeeRawUnits()))
                  .accountOrDefault(kRecipient)
                  .balance() == spendAmount,
          "Reloaded runtime must independently replay the treasury balance "
          "change.");

  // `nodo chain audit`: FinalizedTreasuryAudit (run inside auditLoadedRuntime)
  // must accept the real treasury evidence now embedded in the finalized
  // artifact for the execution block.
  const node::ChainAuditResult chainAudit =
      node::ChainAuditor::auditLoadedRuntime(
          reloaded, directoryConfig.epochMonetaryReportPath(),
          directoryConfig.epochTreasuryReportPath());
  require(chainAudit.passed(), "Chain audit must pass on a freshly reloaded "
                               "node: " +
                                   chainAudit.toHumanReadableString());

  // `nodo governance audit`: the treasury-spend proposal's decision and
  // execution must independently re-verify from the reloaded
  // GovernanceExecutor state alone, with no separately persisted lifecycle
  // store required.
  const node::GovernanceExecutor &governance =
      reloaded.runtime().governanceExecutor();
  const node::GovernanceExecutor::GovernanceProposalSnapshot snapshot =
      governance.proposalSnapshot(nodo::crypto::Hash256::parseHex(proposalId));
  const std::optional<economics::GovernanceLifecycleRecord> decided =
      node::GovernanceLifecycleRecordBuilder::buildDecided(snapshot);
  require(decided.has_value(), "Reloaded state must produce a decided "
                               "lifecycle record for the executed treasury "
                               "proposal.");
  require(!reloaded.loadedArtifacts().empty(), "Reload must expose the execution artifact.");
  const auto &evidence = reloaded.loadedArtifacts().back().treasurySection().executionEvidence();
  require(evidence.size() == 1 && evidence.front().hasGovernanceContext() &&
              evidence.front().governanceContext().governanceLifecycle.encode() == decided->encode(),
          "Complete embedded treasury decision must match the lifecycle reconstructed from replay.");
  const economics::GovernanceLifecycleRecord executedLifecycle =
      node::GovernanceLifecycleRecordBuilder::buildExecuted(
          *decided, snapshot.executedAtHeight);
  require(economics::GovernanceLifecycleVerifier::verify(executedLifecycle)
              .verified(),
          "Governance audit must independently verify the executed treasury "
          "lifecycle record after a fresh reload.");

  // A later block without an execution must retain every prior spend.
  const auto spent = readFile(directoryConfig.epochTreasuryReportPath());
  require(node::EpochTreasuryReportStore::decode(spent).spendRecordCount() == 1,
          "Finalization did not report the successful treasury execution.");
  admit(runtime, signedTransfer(kFillerRecipient, 6, kTimestamp + 11), kTimestamp + 11);
  produceBlock(runtime, kTimestamp + 12, directoryConfig);
  require(readFile(directoryConfig.epochTreasuryReportPath()) == spent,
          "A later transfer discarded the earlier treasury spend.");
  const auto afterTransfer = node::RuntimeStateLoader::loadFromDataDirectory(
      directoryConfig, genesisConfig(), localPeer(), true);
  require(afterTransfer.loaded(), afterTransfer.reason());
  require(node::ChainAuditor::auditLoadedRuntime(
              afterTransfer, directoryConfig.epochMonetaryReportPath(),
              directoryConfig.epochTreasuryReportPath()).passed(),
          "Strict audit failed after a treasury execution followed by a transfer.");

  // Exercise a cold rebuild from the original approved execution evidence.
  std::filesystem::remove(directoryConfig.epochTreasuryReportPath());
  node::CommittedEpochReports::refresh(
      directoryConfig, afterTransfer.runtime(), afterTransfer.manifest());
  require(readFile(directoryConfig.epochTreasuryReportPath()) == spent,
          "Cold treasury reconstruction changed the prior spend digest.");

  clean(path);
}

// Ticket 4.2 item 4: execution evidence that does not correspond to a
// genuinely valid, verifiable governance decision must be rejected at the
// finalization/artifact-validation layer, not silently accepted on reload.
// This tampers with the declared lifecycle state embedded in an otherwise
// real, correctly-produced finalized artifact and confirms a fresh reload
// refuses to load it.
void testTamperedExecutionEvidenceRejectedAtReload() {
  const std::filesystem::path path = tempPath("tampered");
  clean(path);
  const node::NodeDataDirectoryConfig directoryConfig(path);
  require(node::NodeDataDirectory::initialize(directoryConfig, genesisConfig(),
                                              localPeer(), kTimestamp + 1)
              .initialized(),
          "Data directory must initialize.");

  node::NodeRuntime runtime = startRuntime();
  const utils::Amount spendAmount = utils::Amount::fromRawUnits(15);
  runTreasuryExecutionScenario(runtime, directoryConfig, spendAmount);

  const std::filesystem::path executionBlockPath =
      node::FinalizedBlockStore::blockFilePath(directoryConfig,
                                               runtime.blockchain().tipHeight());
  const std::string original = readFile(executionBlockPath);
  require(original.find(
              "governanceLifecycle.declaredCurrentState=DECIDED_APPROVED") !=
              std::string::npos,
          "Execution block artifact must embed the approving lifecycle "
          "decision verbatim before it can be tampered with.");

  const auto genuine =
      node::FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(original);
  const auto requireReplayRejection = [&](const std::string &edited) {
    const auto parsed =
        node::FinalizedBlockArtifactCodec::decodeBlockArtifactFileContents(edited);
    require(parsed.block().encode() == genuine.block().encode() &&
                parsed.quorumCertificate().encode() == genuine.quorumCertificate().encode() &&
                parsed.postStateRoot() == genuine.postStateRoot() &&
                parsed.artifactDigest() != genuine.artifactDigest(),
            "Only the attached evidence should change, leaving the certified block intact.");
    writeFile(executionBlockPath, edited);
    const auto result = node::RuntimeStateLoader::loadFromDataDirectory(
        directoryConfig, genesisConfig(), localPeer());
    require(!result.loaded() &&
                result.reason().find("treasury execution evidence differs from governance replay") !=
                    std::string::npos,
            "Replay must reject internally consistent substitute evidence. " + result.reason());
  };

  // Change the proposal, spend record and embedded lifecycle together so
  // comparing text fields to each other cannot detect the substitution.
  std::string relabeled = original;
  const std::string purpose = ".purpose=TREASURY_SPEND\n";
  std::size_t count = 0;
  for (auto offset = relabeled.find(purpose); offset != std::string::npos;
       offset = relabeled.find(purpose, offset)) {
    relabeled.replace(offset, purpose.size(), ".purpose=Translated grant\n");
    ++count;
  }
  require(count >= 3, "The scenario must exercise all copies of the treasury purpose.");
  requireReplayRejection(relabeled);

  std::string described = original;
  const std::string reason = "governanceLifecycle.transition.0.reason=-\n";
  const auto position = described.find(reason);
  require(position != std::string::npos, "Expected an empty transition reason.");
  described.replace(position, reason.size(), "governanceLifecycle.transition.0.reason=Submitted\n");
  requireReplayRejection(described);

  std::string tampered = original;
  const std::string needle =
      "governanceLifecycle.declaredCurrentState=DECIDED_APPROVED";
  const std::string replacement =
      "governanceLifecycle.declaredCurrentState=DECIDED_REJECTED";
  tampered.replace(tampered.find(needle), needle.size(), replacement);
  writeFile(executionBlockPath, tampered);

  const node::RuntimeStateLoadResult reloaded =
      node::RuntimeStateLoader::loadFromDataDirectory(
          directoryConfig, genesisConfig(), localPeer());
  require(!reloaded.loaded(),
          "A finalized artifact whose treasury evidence declares a lifecycle "
          "decision inconsistent with its own transition history must be "
          "rejected at reload, not silently accepted.");

  clean(path);
}

} // namespace

int main() {
  try {
    testParentFeeChangesAcrossFinalizationAndRestart();
    testTreasurySpendApprovedExecutedAndAuditedAfterFreshReload();
    testTamperedExecutionEvidenceRejectedAtReload();
    std::cout << "Treasury governance execution end-to-end tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Treasury governance execution end-to-end tests FAILED: "
              << error.what() << '\n';
    return 1;
  }
}
