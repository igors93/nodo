#include "../common/FundedProtocolFixture.hpp"
#include "core/StateTransitionPreview.hpp"

#include <algorithm>
#include <iostream>
#include <stdexcept>

namespace {
using namespace nodo;
namespace funded = test::fundedProtocol;

void requireCondition(bool condition, const std::string &message) {
  if (!condition)
    throw std::runtime_error(message);
}

core::Block testBlock() {
  return funded::draft(funded::base().blockchain());
}

void testEngineRejectsStructuralContext() {
  const core::StateTransitionPreviewContext context =
      core::StateTransitionPreviewContext::structuralOnly(1);

  const core::StateTransitionPreviewResult result =
      core::StateTransitionEngine::executeBlock(testBlock(), context);

  requireCondition(
      !result.accepted() &&
          result.status() ==
              core::StateTransitionPreviewStatus::INVALID_CONTEXT &&
          result.reason().find("Authoritative protocol execution") !=
              std::string::npos,
      "StateTransitionEngine must reject structural-only contexts.");
}

void testEngineRejectsLegacyDomainTransitionFallback() {
  const auto parent = funded::context(funded::base().blockchain());
  const auto &network = funded::genesis().networkParameters();
  const core::StateTransitionPreviewContext context(
      1, parent.accountStateView(), false, true, "", 0, network.chainId(), network.networkName(), {},
      [](const core::AccountStateView &accounts, utils::Amount,
         const std::vector<core::Transaction> &,
         const std::vector<core::LedgerRecord> &, std::int64_t) {
        return core::DeterministicStateTransitionResult::accepted(
            accounts, {{"legacy_domain", "fallback"}});
      });

  const core::StateTransitionPreviewResult result =
      core::StateTransitionEngine::executeBlock(testBlock(), context);

  requireCondition(
      !result.accepted() &&
          result.status() ==
              core::StateTransitionPreviewStatus::INVALID_CONTEXT &&
          result.reason().find("protocol-domain executor") != std::string::npos,
      "StateTransitionEngine must reject legacy state-domain transition "
      "fallback contexts.");
}

void testPreviewStillSupportsNonAuthoritativeSimulation() {
  const core::StateTransitionPreviewContext context =
      core::StateTransitionPreviewContext::structuralOnly(1);

  const core::StateTransitionPreviewResult result =
      core::StateTransitionPreview::previewBlock(testBlock(), context);

  requireCondition(result.accepted(),
                   "StateTransitionPreview should remain available for "
                   "non-authoritative simulation.");
}

void testEngineAcceptsAuthoritativeContext() {
  const core::StateTransitionPreviewResult result =
      core::StateTransitionEngine::executeBlock(testBlock(),
          funded::context(funded::base().blockchain()));

  requireCondition(result.accepted() && !result.stateRoot().isZero() &&
                       !result.receiptsRoot().isZero() && result.receipts().size() == 1,
                   "Funded authoritative execution failed. " + result.reason());
  const auto &domains = result.receipts().front().touchedDomains();
  requireCondition(std::find(domains.begin(), domains.end(), "coin_lots") != domains.end() &&
                       result.receipts().front().resourceUnits() > 0,
                   "A metered transfer must commit the monetary lot transition.");
}

} // namespace

int main() {
  try {
    testEngineRejectsStructuralContext();
    testEngineRejectsLegacyDomainTransitionFallback();
    testPreviewStillSupportsNonAuthoritativeSimulation();
    testEngineAcceptsAuthoritativeContext();
    std::cout << "Nodo state transition engine tests passed.\n";
    return 0;
  } catch (const std::exception &error) {
    std::cerr << "Nodo state transition engine tests failed: " << error.what()
              << "\n";
    return 1;
  }
}
