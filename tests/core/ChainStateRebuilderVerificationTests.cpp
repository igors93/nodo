#include "../common/FundedProtocolFixture.hpp"
#include "core/ChainStateRebuilder.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;
using nodo::core::ChainStateRebuilder;
using nodo::core::StateRebuildReport;

namespace funded = test::fundedProtocol;
void requireCondition(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

void testGenesisOnlyChainPassesVerification() {
  auto chain = funded::base().blockchain();

  const StateRebuildReport report =
      ChainStateRebuilder::rebuildAndVerifyViaEngine(
          chain, funded::context);

  requireCondition(report.success(),
                   "Genesis-only chain must pass: " + report.failureReason());
  requireCondition(report.commitmentVerificationPassed(),
                   "Genesis-only chain commitment verification must pass.");
  requireCondition(report.blockCount() == 1,
                   "Genesis-only chain should have blockCount=1.");
}

void testTwoBlockChainPassesVerification() {
  auto chain = funded::base().blockchain();

  const auto block1 = funded::committed(chain);
  chain.addBlock(block1);

  const StateRebuildReport report =
      ChainStateRebuilder::rebuildAndVerifyViaEngine(
          chain, funded::context);

  requireCondition(report.success(),
                   "Two-block chain with valid commitments must pass: " +
                       report.failureReason());
  requireCondition(report.commitmentVerificationPassed(),
                   "Two-block chain commitment verification must pass.");
  requireCondition(report.blockCount() == 2,
                   "Two-block chain should have blockCount=2.");
}

void testBlockWithTamperedStateRootFails() {
  auto chain = funded::base().blockchain();

  const auto block1 = funded::committed(chain);

  // Replace stateRoot with a garbage value.
  const core::Block tamperedBlock1(
      block1.index(), block1.parent(), block1.records(),
      block1.timestamp(),
      crypto::Hash256::parseHex(
          "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
      block1.receiptsRoot(), block1.resources());

  core::Blockchain tamperedChain;
  tamperedChain.addGenesisBlock(chain.blocks()[0]);
  tamperedChain.addBlock(tamperedBlock1);

  const StateRebuildReport report =
      ChainStateRebuilder::rebuildAndVerifyViaEngine(
          tamperedChain, funded::context);

  requireCondition(
      !report.success(),
      "Tampered stateRoot must cause rebuildAndVerifyViaEngine to fail.");
  requireCondition(
      !report.commitmentVerificationPassed(),
      "commitmentVerificationPassed must be false for tampered chain.");
  requireCondition(
      report.firstFailedCommitmentHeight() == 1,
      "firstFailedCommitmentHeight must be 1 for tampered block 1.");
  requireCondition(report.commitmentFailureReason().find("State root mismatch") != std::string::npos,
                   "The state root must be the cause of rejection.");
}

void testBlockWithTamperedReceiptsRootFails() {
  auto chain = funded::base().blockchain();

  const auto block1 = funded::committed(chain);

  const core::Block tamperedBlock1(
      block1.index(), block1.parent(), block1.records(),
      block1.timestamp(), block1.stateRoot(),
      crypto::Hash256::parseHex(
          "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
      block1.resources());

  core::Blockchain tamperedChain;
  tamperedChain.addGenesisBlock(chain.blocks()[0]);
  tamperedChain.addBlock(tamperedBlock1);

  const StateRebuildReport report =
      ChainStateRebuilder::rebuildAndVerifyViaEngine(
          tamperedChain, funded::context);

  requireCondition(
      !report.success(),
      "Tampered receiptsRoot must cause rebuildAndVerifyViaEngine to fail.");
  requireCondition(
      !report.commitmentVerificationPassed(),
      "commitmentVerificationPassed must be false for tampered receipts root.");
  requireCondition(report.firstFailedCommitmentHeight() == 1,
                   "firstFailedCommitmentHeight must be 1.");
  requireCondition(report.commitmentFailureReason().find("Receipts root mismatch") != std::string::npos,
                   "The receipts root must be the cause of rejection.");
}

void testReportSerializesNewFields() {
  auto chain = funded::base().blockchain();

  const StateRebuildReport report =
      ChainStateRebuilder::rebuildAndVerifyViaEngine(
          chain, funded::context);

  const std::string serialized = report.serialize();

  requireCondition(serialized.find("commitmentVerificationPassed=true") !=
                       std::string::npos,
                   "Serialized report must contain "
                   "commitmentVerificationPassed=true for genesis chain.");
  requireCondition(
      serialized.find("firstFailedCommitmentHeight=0") != std::string::npos,
      "Serialized report must contain firstFailedCommitmentHeight=0.");
}

void testAuditBlockchainDoesNotSetCommitmentFields() {
  auto chain = funded::base().blockchain();

  // auditBlockchain does NOT call the engine — commitment fields should be
  // defaults.
  const StateRebuildReport report = ChainStateRebuilder::auditBlockchain(chain);

  requireCondition(report.success(),
                   "auditBlockchain should succeed on a valid genesis chain.");
  requireCondition(!report.commitmentVerificationPassed(),
                   "auditBlockchain must NOT set commitmentVerificationPassed "
                   "(no engine call).");
}

} // namespace

int main() {
  try {
    testGenesisOnlyChainPassesVerification();
    std::cout << "PASS testGenesisOnlyChainPassesVerification" << std::endl;

    testTwoBlockChainPassesVerification();
    std::cout << "PASS testTwoBlockChainPassesVerification" << std::endl;

    testBlockWithTamperedStateRootFails();
    std::cout << "PASS testBlockWithTamperedStateRootFails" << std::endl;

    testBlockWithTamperedReceiptsRootFails();
    std::cout << "PASS testBlockWithTamperedReceiptsRootFails" << std::endl;

    testReportSerializesNewFields();
    std::cout << "PASS testReportSerializesNewFields" << std::endl;

    testAuditBlockchainDoesNotSetCommitmentFields();
    std::cout << "PASS testAuditBlockchainDoesNotSetCommitmentFields"
              << std::endl;

    std::cout << "All ChainStateRebuilderVerificationTests passed."
              << std::endl;
    return 0;
  } catch (const std::exception &e) {
    std::cerr << "FAIL: " << e.what() << std::endl;
    return 1;
  }
}
