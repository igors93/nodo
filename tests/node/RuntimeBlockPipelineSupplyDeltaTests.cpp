#include "node/RuntimeBlockPipeline.hpp"
#include "node/RuntimeMonetaryValidation.hpp"
#include "node/FinalizedSupplyAudit.hpp"
#include "node/ProtocolStateTransition.hpp"
#include "node/ProtocolDomainCodec.hpp"
#include "economics/EpochMonetaryReport.hpp"
#include "core/TransactionPayload.hpp"
#include "node/NodeRuntime.hpp"
#include "config/NetworkParameters.hpp"
#include "core/Transaction.hpp"
#include "core/TransactionBuilder.hpp"
#include "crypto/Bls12381SignatureProvider.hpp"
#include "crypto/Ed25519SignatureProvider.hpp"
#include "crypto/KeyPair.hpp"
#include "crypto/Signer.hpp"
#include "utils/Amount.hpp"

#include <cassert>
#include <stdexcept>
#include <string>

// Item 8: regression tests proving cumulative supply accounting works.

namespace {

using nodo::config::BootstrapValidatorConfig;
using nodo::config::GenesisAccountConfig;
using nodo::config::GenesisConfig;
using nodo::config::NetworkParameters;
using nodo::crypto::Bls12381SignatureProvider;
using nodo::crypto::CryptoPolicy;
using nodo::crypto::Ed25519SignatureProvider;
using nodo::crypto::KeyPair;
using nodo::crypto::SecurityContext;
using nodo::crypto::Signer;
using nodo::node::NodeRuntime;
using nodo::node::NodeRuntimeConfig;
using nodo::node::NodeRuntimeFactory;
using nodo::node::RuntimeBlockPipeline;
using nodo::node::RuntimeBlockPipelineConfig;
using nodo::node::RuntimeBlockPipelineStatus;
using nodo::p2p::PeerInfo;
using nodo::utils::Amount;

constexpr std::int64_t kTimestamp = 1900000000;

KeyPair validatorKeyPair() {
    return KeyPair::createDeterministicBls12381KeyPair("supply-delta-test-validator");
}

KeyPair userKeyPair() {
    return KeyPair::createDeterministicEd25519KeyPair("supply-delta-test-user");
}

GenesisConfig genesisConfig() {
    return GenesisConfig(
        NetworkParameters::developmentLocal(),
        kTimestamp,
        {BootstrapValidatorConfig::funded(validatorKeyPair(), 1, 1'000'000, "sd-validator")},
        {GenesisAccountConfig(userKeyPair().address().value(), Amount::fromRawUnits(1000000000000LL), 0)},
        "sd-test-genesis"
    );
}

Signer validatorSigner() {
    static const Bls12381SignatureProvider p;
    return Signer(validatorKeyPair(), p);
}

Signer userSigner() {
    static const Ed25519SignatureProvider p;
    return Signer(userKeyPair(), p);
}

NodeRuntime startRuntime() {
    const auto result = NodeRuntimeFactory::startFromGenesis(
        NodeRuntimeConfig(genesisConfig(),
            PeerInfo("sd-peer", "127.0.0.1:9500", "nodo/0.11", 0, kTimestamp), 16)
    );
    assert(result.started());
    return result.runtime();
}

void admitTransfer(NodeRuntime& runtime, std::uint64_t nonce) {
    const auto tx = nodo::core::TransactionBuilder::buildSignedTransfer(
        nodo::core::TransactionBuildRequest(
            "sd-recipient", Amount::fromRawUnits(1000), Amount::fromRawUnits(10000),
            nonce, kTimestamp + 10
        ),
        userSigner(),
        "nodo-localnet-1"
    );
    assert(runtime.mutableMempool().admitTransaction(
        tx, CryptoPolicy::developmentPolicy(),
        SecurityContext::USER_TRANSACTION, kTimestamp + 11
    ).accepted());
}

void admitBurn(NodeRuntime& runtime, std::uint64_t nonce, std::int64_t amount) {
    const auto tx = nodo::core::TransactionBuilder::buildSignedBurn(
        nodo::core::TransactionBuildRequest(
            "nodo_burn", Amount::fromRawUnits(amount), Amount::fromRawUnits(10000),
            nonce, kTimestamp + 10
        ),
        userSigner(), "nodo-localnet-1"
    );
    assert(runtime.mutableMempool().admitTransaction(
        tx, CryptoPolicy::developmentPolicy(),
        SecurityContext::USER_TRANSACTION, kTimestamp + 11
    ).accepted());
}

// 1. Pipeline finalized result exposes a valid SupplyDelta.
void testPipelineFinalizedResultHasValidSupplyDelta() {
    NodeRuntime runtime = startRuntime();
    admitTransfer(runtime, 1);

    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner()
    );
    assert(result.finalized());
    assert(result.supplyDelta().isValid());
}

// 2. Pipeline SupplyDelta.burnedAmount > 0 for a block with fee.
void testPipelineDeltaHasNonZeroBurnForFeeBlock() {
    NodeRuntime runtime = startRuntime();
    admitTransfer(runtime, 1);

    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner()
    );
    assert(result.finalized());
    const auto offered = Amount(10000);
    assert(result.totalFee() == offered);
    assert(result.supplyDelta().burnedAmount() == offered);
    assert(result.feeBurnRecord().burnAmount() == offered);
    assert(result.supplyDelta().burnRecords().size() == 1);
    assert(result.supplyDelta().burnRecords().front().burnId() ==
           nodo::economics::BurnRecord::feeBurnId(result.block().index()));
    assert(result.rewardDistributions().empty());
    assert(result.treasuryFeeRecord().treasuryAmount().isZero());

    // The monetary gate independently recomputes the charge from the block.
    const auto validate = [&](Amount declared, Amount parentSupply) {
        return nodo::node::RuntimeMonetaryValidation::validateCandidate(
            runtime.config().genesisConfig(), result.block(), declared, parentSupply, runtime.burnRecords());
    };
    const auto parentSupply = result.supplyDelta().supplyBefore();
    assert(!validate(Amount(9999), parentSupply).isAccepted());
    assert(!validate(Amount(10001), parentSupply).isAccepted());
    assert(!validate(offered, Amount(9999)).isAccepted());
    const auto rebuilt = validate(offered, parentSupply);
    assert(rebuilt.isAccepted() && rebuilt.supplyDelta().encode() == result.supplyDelta().encode());
    assert(runtime.supplyState().latestSupply() == parentSupply - offered);
}

// 3. Two blocks do not reset supplyBefore to genesis on second block.
void testTwoBlocksSupplyChainsCorrectly() {
    NodeRuntime runtime = startRuntime();

    // Block 1.
    admitTransfer(runtime, 1);
    const auto result1 = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner()
    );
    assert(result1.finalized());
    const Amount supplyAfterBlock1 = result1.supplyDelta().supplyAfter();

    // Block 2 â€” after finalization, the consensus round resets to 1 for the next height.
    admitTransfer(runtime, 2);
    const auto result2 = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 30),
        validatorSigner()
    );
    assert(result2.finalized());

    // supplyBefore for block 2 must equal supplyAfter of block 1.
    assert(result2.supplyDelta().supplyBefore() == supplyAfterBlock1);
    assert(result2.feeBurnRecord().supplyBefore() == supplyAfterBlock1);
    assert(result2.monetaryFirewallAudit().supplyLedger().supplyBefore() == supplyAfterBlock1);
    assert(result2.monetaryFirewallAudit().supplyLedger().supplyAfter() == result2.supplyDelta().supplyAfter());
}

// 4. NodeRuntime supply state tracks latest supply after finalization.
void testNodeRuntimeSupplyStateIsUpdatedAfterFinalization() {
    NodeRuntime runtime = startRuntime();
    const Amount genesisSupply = runtime.supplyState().latestSupply();
    assert(!genesisSupply.isZero());

    admitTransfer(runtime, 1);
    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner()
    );
    assert(result.finalized());

    // After finalization, latest supply should be lower than genesis (fee was burned).
    assert(runtime.supplyState().latestSupply() < genesisSupply);
    assert(runtime.supplyState().latestSupply() == result.supplyDelta().supplyAfter());
}

// 5. SupplyDelta blockHash matches the finalized block hash.
void testSupplyDeltaBlockHashMatchesFinalizedBlock() {
    NodeRuntime runtime = startRuntime();
    admitTransfer(runtime, 1);
    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime,
        RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner()
    );
    assert(result.finalized());
    assert(result.supplyDelta().blockHash() == result.block().hash());
    assert(result.supplyDelta().blockHeight() == result.block().index());
}

void testVoluntaryBurnChangesAccountsAndCanonicalSupply() {
    NodeRuntime runtime = startRuntime();
    const Amount beforeSupply = runtime.supplyState().latestSupply();
    const Amount beforeBalance = runtime.cachedAccountStateAtTip(0)
        .accountOrDefault(userKeyPair().address().value()).balance();
    admitBurn(runtime, 1, 5000);
    const auto result = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, RuntimeBlockPipelineConfig(100, 1, 1, kTimestamp + 20),
        validatorSigner());
    assert(result.finalized());
    // The voluntary burn is distinct from the entire signed fee.
    assert(result.supplyDelta().burnRecords().size() == 2);
    assert(result.feeBurnRecord().burnAmount() == Amount(10000));
    assert(result.supplyDelta().burnedAmount().rawUnits() == 15000);
    assert(runtime.supplyState().latestSupply().rawUnits() ==
        beforeSupply.rawUnits() - 15000);
    const Amount afterBalance = runtime.cachedAccountStateAtTip(0)
        .accountOrDefault(userKeyPair().address().value()).balance();
    assert(afterBalance.rawUnits() == beforeBalance.rawUnits() - 15000);
}

void testExpiredGovernanceDepositBurnIsIndexedAndAudited() {
    using namespace nodo;
    auto runtime = startRuntime();
    const auto& genesis = runtime.config().genesisConfig();
    const auto initial = genesis.initialSupply();
    const auto proposal = core::TransactionBuilder::buildSignedGovernanceProposal(
        core::GovernanceProposalPayload::parameterChange(
            core::GovernanceParameterTarget::MINIMUM_FEE_RAW, 500, 3, 1, 1).encode(),
        Amount(10000), 1, kTimestamp + 10, userSigner(), genesis.networkParameters().chainId());
    assert(runtime.mutableMempool().admitTransaction(
        proposal, CryptoPolicy::developmentPolicy(), SecurityContext::USER_TRANSACTION,
        kTimestamp + 11).accepted());
    const auto first = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {100, 1, 1, kTimestamp + 20}, validatorSigner());
    if (!first.finalized()) throw std::runtime_error(first.reason());
    const auto before = runtime.burnRecords();
    assert(proposal.amount() == Amount(1) && runtime.monetaryLots().deposits() == Amount(1));
    assert(first.supplyDelta().burnedAmount() == proposal.fee() && before.depositBurnsAt(1).empty());

    // The voting window closes without a vote. A second block consumes the
    // deposit and burns its own fee. The original fee is not counted again.
    admitTransfer(runtime, 2);
    const auto second = RuntimeBlockPipeline::produceAndFinalizeLocalnetBlock(
        runtime, {100, 1, 1, kTimestamp + 30}, validatorSigner());
    if (!second.finalized()) throw std::runtime_error(second.reason());
    const auto& delta = second.supplyDelta();
    const auto& burns = runtime.burnRecords();
    const auto deposits = burns.depositBurnsAt(2);
    assert(deposits.size() == 1 && deposits.front().amount() == proposal.amount() &&
           deposits.front().sourceAddress() == proposal.fromAddress() &&
           deposits.front().burnType() == economics::BurnType::GOVERNANCE_DEPOSIT_BURN);
    assert(before.depositBurnsAt(2).empty() && burns.depositBurnsAt(1).empty() &&
           burns.depositBurnsAt(3).empty() && runtime.monetaryLots().deposits().isZero());
    assert(delta.burnRecords().size() == 2 && delta.burnedAmount() == Amount(10001) &&
           second.feeBurnRecord().burnAmount() == Amount(10000) &&
           second.monetaryFirewallAudit().supplyLedger().burned() == Amount(10001) &&
           runtime.supplyState().latestSupply() == initial - Amount(20001));

    const auto replay = node::ProtocolStateTransition::replayToTip(genesis, runtime.blockchain(), 0);
    auto restored = node::ProtocolDomainCodec::decodeState(
        node::ProtocolDomainCodec::encodeState(replay.execution)).burns;
    assert(restored == burns && restored.matchesAt(2, delta.burnRecords()));
    bool duplicate = false;
    try { restored.add(deposits.front()); } catch (const std::invalid_argument&) { duplicate = true; }
    assert(duplicate && restored == burns && restored.depositBurnsAt(2).size() == 1);

    const auto policy = economics::MonetaryPolicy::localnetDefault(
        genesis.networkParameters().chainId(), initial);
    economics::EpochMonetaryReport report;
    assert(node::FinalizedSupplyAudit::auditAndRebuildReport(
        policy, runtime.supplyState(), restored, report).passed());
    assert(report.totalBurned() == Amount(20001) && report.burnRecordCount() == 3);

    // Reclassifying the forfeiture as voluntary preserves every total.
    // The audit must still reject the substituted record at height two.
    economics::BurnHistory relabeled;
    for (const auto& burn : burns.records()) {
        relabeled.add(burn.burnType() == economics::BurnType::GOVERNANCE_DEPOSIT_BURN
            ? economics::BurnRecord(burn.burnId(), burn.blockHeight(), burn.epoch(),
                                    burn.sourceAddress(), burn.amount(),
                                    economics::BurnType::VOLUNTARY_BURN)
            : burn);
    }
    const auto audit = node::FinalizedSupplyAudit::auditAndRebuildReport(
        policy, runtime.supplyState(), relabeled, report);
    assert(!audit.passed() && audit.failedBlockHeight() == 2);
    assert(!node::RuntimeMonetaryValidation::validateCandidate(
        genesis, second.block(), Amount(10000), delta.supplyBefore(), relabeled).isAccepted());
}

} // namespace

int main() {
    testPipelineFinalizedResultHasValidSupplyDelta();
    testPipelineDeltaHasNonZeroBurnForFeeBlock();
    testTwoBlocksSupplyChainsCorrectly();
    testNodeRuntimeSupplyStateIsUpdatedAfterFinalization();
    testSupplyDeltaBlockHashMatchesFinalizedBlock();
    testVoluntaryBurnChangesAccountsAndCanonicalSupply();
    testExpiredGovernanceDepositBurnIsIndexedAndAudited();
    return 0;
}
