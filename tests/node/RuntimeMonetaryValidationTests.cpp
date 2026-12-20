#include "node/RuntimeMonetaryValidation.hpp"
#include "config/NetworkParameters.hpp"
#include "core/Block.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "node/NodeRuntime.hpp"
#include "node/RuntimeBlockPipeline.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <string>

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisAccountConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::node::NodeRuntime;
using nodo::node::NodeRuntimeConfig;
using nodo::node::NodeRuntimeFactory;
using nodo::node::RuntimeMonetaryValidation;
using nodo::node::RuntimeMonetaryValidationStatus;
using nodo::p2p::PeerInfo;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

GenesisConfig minimalGenesisConfig() {
    const nodo::crypto::PublicKey validatorPubKey =
        nodo::crypto::KeyPair::createDeterministicBls12381KeyPair(
            "rmv-test-validator"
        ).publicKey();

    return GenesisConfig(
        NetworkParameters::developmentLocal(),
        kTimestamp,
        {BootstrapValidatorConfig::funded(
             nodo::crypto::KeyPair::createDeterministicBls12381KeyPair(
                 "rmv-test-validator"), 1, 1'000'000, "rmv-test-validator")},
        {GenesisAccountConfig("nodo1test001", Amount::fromRawUnits(1000000), 0)},
        "rmv-test-genesis"
    );
}

NodeRuntime startRuntime() {
    const auto result = NodeRuntimeFactory::startFromGenesis(
        NodeRuntimeConfig(
            minimalGenesisConfig(),
            PeerInfo("rmv-peer", "127.0.0.1:9400", "nodo/0.11", 0, kTimestamp),
            16
        )
    );
    assert(result.started());
    return result.runtime();
}

void testAcceptedResultReportsAccepted() {
    NodeRuntime runtime = startRuntime();
    const auto& genesisBlock = runtime.blockchain().blocks().front();

    const auto result = RuntimeMonetaryValidation::validateCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(0),
        runtime.supplyState().latestSupply(), runtime.burnRecords()
    );

    assert(result.isAccepted());
    assert(result.status() == RuntimeMonetaryValidationStatus::ACCEPTED);
    assert(result.reason().empty());
}

void testNoOpCandidateWithZeroFeePassesGate() {
    NodeRuntime runtime = startRuntime();
    const auto& genesisBlock = runtime.blockchain().blocks().front();

    const auto result = RuntimeMonetaryValidation::validateCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(0),
        runtime.supplyState().latestSupply(), runtime.burnRecords()
    );

    assert(result.isAccepted());
    assert(result.supplyDelta().isValid());
    assert(result.supplyDelta().mintedAmount().isZero());
    assert(result.supplyDelta().burnedAmount().isZero());
}

void testCannotInventAFeeBurnInGenesis() {
    NodeRuntime runtime = startRuntime();
    const auto& genesisBlock = runtime.blockchain().blocks().front();

    const auto result = RuntimeMonetaryValidation::validateCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(20),
        runtime.supplyState().latestSupply(), runtime.burnRecords()
    );

    assert(!result.isAccepted());
    assert(result.status() == RuntimeMonetaryValidationStatus::MONETARY_CONTEXT_UNAVAILABLE);
}

void testResultSerializationIncludesStatus() {
    NodeRuntime runtime = startRuntime();
    const auto& genesisBlock = runtime.blockchain().blocks().front();

    const auto result = RuntimeMonetaryValidation::validateCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(0),
        runtime.supplyState().latestSupply(), runtime.burnRecords()
    );

    const std::string s = result.serialize();
    assert(!s.empty());
    assert(s.find("ACCEPTED") != std::string::npos);
}

void testStatusToString() {
    assert(nodo::node::runtimeMonetaryValidationStatusToString(
               RuntimeMonetaryValidationStatus::ACCEPTED) == "ACCEPTED");
    assert(nodo::node::runtimeMonetaryValidationStatusToString(
               RuntimeMonetaryValidationStatus::MONETARY_CONTEXT_UNAVAILABLE) ==
           "MONETARY_CONTEXT_UNAVAILABLE");
    assert(nodo::node::runtimeMonetaryValidationStatusToString(
               RuntimeMonetaryValidationStatus::REJECTED_BY_GATE) ==
           "REJECTED_BY_GATE");
}

// validateFirstBlockCandidate rejects any block whose index is not 1.
void testValidateFirstBlockCandidateRejectsNonHeightOne() {
    NodeRuntime runtime = startRuntime();
    // Genesis block has index 0 â€” must be rejected.
    const auto& genesisBlock = runtime.blockchain().blocks().front();
    assert(genesisBlock.index() == 0);

    const auto result = RuntimeMonetaryValidation::validateFirstBlockCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(0), runtime.burnRecords()
    );

    assert(!result.isAccepted());
    assert(result.status() == RuntimeMonetaryValidationStatus::MONETARY_CONTEXT_UNAVAILABLE);
    assert(!result.reason().empty());
}

void testCandidateRequiresExplicitSupplyBefore() {
    NodeRuntime runtime = startRuntime();
    const auto& genesisBlock = runtime.blockchain().blocks().front();
    const Amount explicitSupply = runtime.supplyState().latestSupply();

    const auto result = RuntimeMonetaryValidation::validateCandidate(
        runtime.config().genesisConfig(),
        genesisBlock,
        Amount::fromRawUnits(0),
        explicitSupply, runtime.burnRecords()
    );

    assert(result.isAccepted());
    assert(result.supplyDelta().supplyBefore() == explicitSupply);
}

} // namespace

int main() {
    testAcceptedResultReportsAccepted();
    testNoOpCandidateWithZeroFeePassesGate();
    testCannotInventAFeeBurnInGenesis();
    testResultSerializationIncludesStatus();
    testStatusToString();
    testValidateFirstBlockCandidateRejectsNonHeightOne();
    testCandidateRequiresExplicitSupplyBefore();
    return 0;
}
