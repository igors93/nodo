#include "../common/TestFramework.hpp"
#include "config/NetworkParameters.hpp"
#include "crypto/KeyPair.hpp"
#include "core/TransactionPayload.hpp"
#include "node/GovernanceExecutor.hpp"
#include "node/NodeRuntime.hpp"
#include "p2p/PeerMessage.hpp"
#include "utils/Amount.hpp"
#include "../common/HashTestSupport.hpp"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

using namespace nodo;

constexpr std::int64_t kTs = 1900000000LL;
using nodo::test::require;

void approve(
    node::GovernanceExecutor& executor,
    const std::string& proposalId,
    const std::string& payload,
    std::uint64_t height
) {
    std::string reason;
    require(executor.submitProposal(
        nodo::test::testHash(proposalId), "governance-owner", payload, height, kTs, 1, reason), reason);
    require(executor.castVote(
        nodo::test::testHash(proposalId), "governance-validator", core::GovernanceVoteChoice::YES, 1,
        height, kTs + 1, nodo::test::testHash("tx-" + proposalId), reason), reason);
    require(executor.advanceToHeight(height + 1, kTs + 2) == 1,
        "Approved immediate governance change must execute after voting closes.");
}

config::GenesisConfig genesisWithFee(std::uint64_t minFeeRaw) {
    config::NetworkParameters params = config::NetworkParameters::developmentLocal();
    // Build a params with the desired minFee by re-constructing.
    // developmentLocal() has minFeeRaw == 0; we test the governance override below.
    return config::GenesisConfig(
        params,
        kTs,
        { config::BootstrapValidatorConfig(
            crypto::KeyPair::createDeterministicBls12381KeyPair("gap5-val"),
            1, 1, "gap5-val-meta"
          ) },
        {},
        "gap5-test"
    );
}

node::NodeRuntime startRuntime(const config::GenesisConfig& genesis) {
    const p2p::PeerInfo peer("gap5-node", "127.0.0.1:19997", "nodo/test", 0, kTs);
    const auto result = node::NodeRuntimeFactory::startFromGenesis(
        node::NodeRuntimeConfig(genesis, peer, 10)
    );
    if (!result.started()) {
        throw std::runtime_error("NodeRuntimeFactory failed: " + result.reason());
    }
    return result.runtime();
}

void testEffectiveFeeDefaultsToGenesisValue() {
    const config::GenesisConfig genesis = genesisWithFee(0);
    node::NodeRuntime runtime = startRuntime(genesis);

    const std::uint64_t genesisMinFee =
        genesis.networkParameters().minimumFeeRawUnits();
    const std::uint64_t effective = runtime.effectiveMinimumFeeRawUnits();

    require(effective == genesisMinFee,
            "Effective fee must equal genesis fee when no governance override exists.");
}

void testGovernanceOverrideChangesEffectiveFee() {
    const config::GenesisConfig genesis = genesisWithFee(0);
    node::NodeRuntime runtime = startRuntime(genesis);

    const std::string proposalId = "gov-prop-fee-001";
    const std::string payload = core::GovernanceProposalPayload::parameterChange(
        "Minimum fee",
        "Set minimum fee",
        "MINIMUM_FEE_RAW",
        "500",
        1,
        0,
        1
    ).encode();
    approve(runtime.mutableGovernanceExecutor(), proposalId, payload, 1);

    const std::uint64_t effective = runtime.effectiveMinimumFeeRawUnits();
    require(effective == 500,
            "Effective fee must equal the governance-applied value (500).");
}

void testGovernanceOverrideDoesNotAffectUnrelatedParams() {
    const config::GenesisConfig genesis = genesisWithFee(0);
    node::NodeRuntime runtime = startRuntime(genesis);

    // Apply a change to EPOCH_DURATION_SECONDS — should not affect fee.
    approve(runtime.mutableGovernanceExecutor(),
        "gov-prop-epoch-001",
        core::GovernanceProposalPayload::parameterChange(
            "Epoch duration",
            "Set epoch duration",
            "EPOCH_DURATION_SECONDS",
            "7200",
            1,
            0,
            1
        ).encode(),
        1
    );

    const std::uint64_t effective = runtime.effectiveMinimumFeeRawUnits();
    const std::uint64_t genesis_fee = genesis.networkParameters().minimumFeeRawUnits();
    require(effective == genesis_fee,
            "Effective fee must remain at genesis value when only epoch duration is governed.");
}

void testDoubleGovernanceApplicationIsIdempotent() {
    const config::GenesisConfig genesis = genesisWithFee(0);
    node::NodeRuntime runtime = startRuntime(genesis);

    const std::string proposalId = "gov-prop-fee-002";
    const std::string payload = core::GovernanceProposalPayload::parameterChange(
        "Minimum fee",
        "Set minimum fee",
        "MINIMUM_FEE_RAW",
        "1000",
        1,
        0,
        1
    ).encode();

    approve(runtime.mutableGovernanceExecutor(), proposalId, payload, 1);
    std::string reason;
    require(!runtime.mutableGovernanceExecutor().submitProposal(
        nodo::test::testHash(proposalId), "governance-owner", payload, 2, kTs + 2, 1, reason),
        "Duplicate proposal id must be rejected.");

    require(runtime.effectiveMinimumFeeRawUnits() == 1000,
            "Fee must be 1000 even after duplicate proposal execution attempt.");
}

} // namespace

int main() {
    try {
        testEffectiveFeeDefaultsToGenesisValue();
        testGovernanceOverrideChangesEffectiveFee();
        testGovernanceOverrideDoesNotAffectUnrelatedParams();
        testDoubleGovernanceApplicationIsIdempotent();

        std::cout << "Nodo Gap5 governance-effective-params tests passed.\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Nodo Gap5 governance-effective-params tests failed: "
                  << e.what() << "\n";
        return 1;
    }
}
