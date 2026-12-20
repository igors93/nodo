#include "node/ProtocolInvariantChecker.hpp"

#include "node/AuthenticatedReplayBase.hpp"
#include "node/RuntimeStateVerifier.hpp"
#include "node/StakeBacking.hpp"
#include "node/ProtocolStateTransition.hpp"

#include <exception>
#include <limits>
#include <set>
#include <sstream>
#include <utility>

namespace nodo::node {

namespace {

class InvariantAudit {
public:
    InvariantAudit()
        : m_checked(0) {}

    ProtocolInvariantCheckResult fail(
        std::string reason
    ) const {
        return ProtocolInvariantCheckResult::failed(
            std::move(reason),
            m_checked
        );
    }

    void checked() {
        ++m_checked;
    }

    std::size_t count() const {
        return m_checked;
    }

private:
    std::size_t m_checked;
};

ProtocolInvariantCheckResult checkVotingStake(const NodeRuntime& runtime, InvariantAudit& audit) {
    const auto& chain = runtime.blockchain();
    audit.checked();
    try {
        const auto &genesis = runtime.config().genesisConfig();
        if (!genesis.networkParameters().isHistoricalReplay()) {
            const auto state = ProtocolStateTransition::replayStateFromRuntime(runtime, 0);
            StakeBacking::verify(state.accounts, state.execution, chain.tipHeight(), &genesis);
            StakeBacking::verifySelection(state.execution,
                state.validatorSetHistory.setAt(chain.nextHeight()), chain.nextHeight());
        }
    } catch (const std::exception& error) {
        return audit.fail(std::string("Invalid voting stake backing. ") + error.what());
    }
    return ProtocolInvariantCheckResult::passed(audit.count());
}

ProtocolInvariantCheckResult checkFinalityWindow(
    const NodeRuntime& runtime,
    InvariantAudit& audit
) {
    const auto& chain = runtime.blockchain();
    const auto& finality = runtime.finalizationRegistry();
    audit.checked();
    if (chain.hasSnapshotBase()) {
        const auto base = chain.replayBase();
        if (!base) {
            return audit.fail("Snapshot base lacks an authenticated replay state.");
        }
        try {
            base->requireMatch(runtime.config().genesisConfig(), chain);
        } catch (const std::exception& error) {
            return audit.fail(error.what());
        }
        if (runtime.supplyState().initialSupply() != base->state().execution.supply) {
            return audit.fail("Supply history does not start at the authenticated checkpoint supply.");
        }
    }
    if (runtime.supplyState().baseHeight() != chain.baseHeight()) {
        return audit.fail("Supply history and blockchain have different bases.");
    }
    const auto highest = finality.highestFinalizedHeight();
    if (!finality.matchesBase(chain) || highest < chain.baseHeight()) {
        return audit.fail("Finalization registry and blockchain have different bases.");
    }
    if (highest > chain.tipHeight()) {
        return audit.fail("Finalized height exceeds latest chain height.");
    }
    if (finality.size() != highest - chain.baseHeight()) {
        return audit.fail("Finalization registry does not cover the finalized height range.");
    }
    return ProtocolInvariantCheckResult::passed(audit.count());
}

ProtocolInvariantCheckResult checkFinalizedRecordsConnect(
    const NodeRuntime& runtime,
    InvariantAudit& audit
) {
    const core::Blockchain& chain =
        runtime.blockchain();

    const consensus::BlockFinalizationRegistry& finality =
        runtime.finalizationRegistry();

    const std::uint64_t highestFinalizedHeight =
        finality.highestFinalizedHeight();

    const auto window = checkFinalityWindow(runtime, audit);
    if (!window.passed()) {
        return window;
    }

    // A checkpoint authenticates the parent hash but has no local body or QC record.
    auto previousHash = chain.baseHash();
    for (auto parent = chain.baseHeight(); parent < highestFinalizedHeight; ++parent) {
        const auto height = parent + 1;
        const std::optional<consensus::FinalizedBlockRecord> record =
            finality.findRecordForHeight(height);

        audit.checked();
        if (!record.has_value()) {
            return audit.fail("Finalization registry has a gap before its highest finalized height.");
        }

        const std::optional<core::Block> blockOpt = chain.blockByHeight(height);
        if (!blockOpt.has_value()) {
            return audit.fail("Finalized record height is outside the local chain.");
        }

        const core::Block& block = *blockOpt;

        if (!record->isStructurallyValid() ||
            !record->matchesBlock(block)) {
            return audit.fail("Finalized record does not match its local chain block.");
        }

        if (block.previousHash() != previousHash) {
            return audit.fail("Finalized block does not connect to its previous local block.");
        }
        previousHash = block.hash();
    }

    return ProtocolInvariantCheckResult::passed(audit.count());
}

} // namespace

ProtocolInvariantCheckResult::ProtocolInvariantCheckResult()
    : m_passed(false),
      m_reason("Uninitialized protocol invariant check result."),
      m_checkedInvariantCount(0) {}

ProtocolInvariantCheckResult ProtocolInvariantCheckResult::passed(
    std::size_t checkedInvariantCount
) {
    ProtocolInvariantCheckResult result;
    result.m_passed = true;
    result.m_reason = "";
    result.m_checkedInvariantCount = checkedInvariantCount;
    return result;
}

ProtocolInvariantCheckResult ProtocolInvariantCheckResult::failed(
    std::string reason,
    std::size_t checkedInvariantCount
) {
    ProtocolInvariantCheckResult result;
    result.m_passed = false;
    result.m_reason = std::move(reason);
    result.m_checkedInvariantCount = checkedInvariantCount;
    return result;
}

bool ProtocolInvariantCheckResult::passed() const {
    return m_passed;
}

const std::string& ProtocolInvariantCheckResult::reason() const {
    return m_reason;
}

std::size_t ProtocolInvariantCheckResult::checkedInvariantCount() const {
    return m_checkedInvariantCount;
}

std::string ProtocolInvariantCheckResult::serialize() const {
    std::ostringstream oss;

    oss << "ProtocolInvariantCheckResult{"
        << "passed=" << (m_passed ? "true" : "false")
        << ";reason=" << m_reason
        << ";checkedInvariantCount=" << m_checkedInvariantCount
        << "}";

    return oss.str();
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkRuntimeAtTip(
    const NodeRuntime& runtime
) {
    InvariantAudit audit;

    audit.checked();
    if (!runtime.isRunning()) {
        return audit.fail("Runtime is not running.");
    }

    audit.checked();
    if (!runtime.config().isValid()) {
        return audit.fail("Runtime config is invalid.");
    }

    const core::Blockchain& chain = runtime.blockchain();

    audit.checked();
    if (chain.empty() || !chain.isTipValid()) {
        return audit.fail("Runtime blockchain tip is empty or invalid.");
    }

    audit.checked();
    if (chain.tipHash().isZero()) {
        return audit.fail("Chain tip hash is unset.");
    }

    audit.checked();
    if (!runtime.validatorRegistry().isValid()) {
        return audit.fail("Validator registry is invalid.");
    }

    const auto backing = checkVotingStake(runtime, audit);
    if (!backing.passed()) return backing;

    const ProtocolInvariantCheckResult penaltyLedgerCheck =
        checkPenaltyLedger(runtime.validatorPenaltyLedger());
    if (!penaltyLedgerCheck.passed()) {
        return penaltyLedgerCheck;
    }

    audit.checked();
    if (runtime.validatorRegistry().activeCount() <
        runtime.config().genesisConfig().networkParameters().minimumValidatorCount()) {
        return audit.fail("Active validator count is below the network minimum.");
    }

    for (const std::string& validatorAddress :
         runtime.validatorRegistry().activeValidatorAddresses()) {
        const core::ValidatorRegistryEntry* entry =
            runtime.validatorRegistry().entryForAddress(validatorAddress);

        audit.checked();
        if (entry == nullptr || !entry->isValid() || !entry->active()) {
            return audit.fail("Invalid validator appears in the active validator set.");
        }

        if (!runtime.validatorRegistry().verifyValidatorIdentity(
                validatorAddress,
                entry->registrationRecord().validatorPublicKey())) {
            return audit.fail("Active validator identity binding failed.");
        }
    }

    audit.checked();
    if (!runtime.finalizationRegistry().isTipValid()) {
        return audit.fail("Finalization registry tip is invalid.");
    }

    const std::uint64_t highestFinalizedHeight =
        runtime.finalizationRegistry().highestFinalizedHeight();
    const auto window = checkFinalityWindow(runtime, audit);
    if (!window.passed()) {
        return window;
    }

    if (highestFinalizedHeight > chain.baseHeight()) {
        const auto tipRecord =
            runtime.finalizationRegistry().findRecordForHeight(highestFinalizedHeight);
        const auto tipBlock = chain.blockByHeight(highestFinalizedHeight);
        audit.checked();
        if (!tipRecord.has_value() || !tipBlock.has_value() ||
            !tipRecord->isStructurallyValid() ||
            !tipRecord->matchesBlock(*tipBlock)) {
            return audit.fail("Latest finalized record does not match its local chain block.");
        }
        const auto parentHash = chain.hashAtHeight(highestFinalizedHeight - 1);
        if (!parentHash.has_value() || tipBlock->previousHash() != *parentHash) {
            return audit.fail("Latest finalized block does not connect to its parent block.");
        }
    }

    try {
        const std::optional<crypto::Hash256> latestStateRoot =
            RuntimeStateVerifier::calculateLatestStateRoot(runtime);
        audit.checked();
        if (!latestStateRoot.has_value()) {
            return audit.fail("Latest state root is absent.");
        }
    } catch (const std::exception& error) {
        return audit.fail(std::string("Latest state root calculation failed: ") + error.what());
    }

    audit.checked();
    if (!runtime.peerManager().isValid()) {
        return audit.fail("Peer manager is invalid.");
    }

    return ProtocolInvariantCheckResult::passed(
        audit.count() + penaltyLedgerCheck.checkedInvariantCount()
    );
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkRuntimeAgainstManifestAtTip(
    const NodeRuntime& runtime,
    const NodeRuntimeManifest& manifest
) {
    ProtocolInvariantCheckResult runtimeCheck = checkRuntimeAtTip(runtime);
    if (!runtimeCheck.passed()) {
        return runtimeCheck;
    }

    InvariantAudit audit;

    const RuntimeStateVerificationResult manifestVerification =
        RuntimeStateVerifier::verifyManifestMatchesRuntime(manifest, runtime);

    audit.checked();
    if (!manifestVerification.verified()) {
        return audit.fail(manifestVerification.reason());
    }

    audit.checked();
    if (manifest.validatorCount() != runtime.validatorRegistry().activeCount()) {
        return audit.fail("Manifest validator count does not match active registry count.");
    }

    audit.checked();
    if (manifest.peerCount() != runtime.peerManager().size()) {
        return audit.fail("Manifest peer count does not match peer manager.");
    }

    audit.checked();
    if (runtime.finalizationRegistry().highestFinalizedHeight() >
        manifest.latestBlockHeight()) {
        return audit.fail("Finalized height exceeds manifest latest height.");
    }

    return ProtocolInvariantCheckResult::passed(
        runtimeCheck.checkedInvariantCount() + audit.count()
    );
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkRuntime(
    const NodeRuntime& runtime
) {
    return checkRuntimeImpl(runtime, nullptr);
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkRuntimeImpl(
    const NodeRuntime& runtime, const crypto::Hash256* replayedRoot
) {
    InvariantAudit audit;

    audit.checked();
    if (!runtime.isRunning()) {
        return audit.fail("Runtime is not running.");
    }

    audit.checked();
    if (!runtime.config().isValid()) {
        return audit.fail("Runtime config is invalid.");
    }

    const core::Blockchain& chain =
        runtime.blockchain();

    audit.checked();
    if (chain.empty() || !chain.isValid()) {
        return audit.fail("Runtime blockchain is empty or invalid.");
    }

    audit.checked();
    if (chain.tipHash().isZero()) {
        return audit.fail("Chain tip hash is unset.");
    }

    audit.checked();
    if (!runtime.validatorRegistry().isValid()) {
        return audit.fail("Validator registry is invalid.");
    }

    const auto backing = checkVotingStake(runtime, audit);
    if (!backing.passed()) return backing;

    const ProtocolInvariantCheckResult penaltyLedgerCheck =
        checkPenaltyLedger(runtime.validatorPenaltyLedger());
    if (!penaltyLedgerCheck.passed()) {
        return penaltyLedgerCheck;
    }

    audit.checked();
    if (runtime.validatorRegistry().activeCount() <
        runtime.config().genesisConfig().networkParameters().minimumValidatorCount()) {
        return audit.fail("Active validator count is below the network minimum.");
    }

    for (const std::string& validatorAddress :
         runtime.validatorRegistry().activeValidatorAddresses()) {
        const core::ValidatorRegistryEntry* entry =
            runtime.validatorRegistry().entryForAddress(validatorAddress);

        audit.checked();
        if (entry == nullptr ||
            !entry->isValid() ||
            !entry->active()) {
            return audit.fail("Invalid validator appears in the active validator set.");
        }

        if (!runtime.validatorRegistry().verifyValidatorIdentity(
                validatorAddress,
                entry->registrationRecord().validatorPublicKey()
            )) {
            return audit.fail("Active validator identity binding failed.");
        }
    }

    audit.checked();
    if (!runtime.finalizationRegistry().isValid()) {
        return audit.fail("Finalization registry is invalid.");
    }

    const ProtocolInvariantCheckResult finalizedRecords =
        checkFinalizedRecordsConnect(
            runtime,
            audit
        );

    if (!finalizedRecords.passed()) {
        return finalizedRecords;
    }

    try {
        const std::optional<crypto::Hash256> latestStateRoot = replayedRoot
            ? std::optional<crypto::Hash256>(*replayedRoot)
            : RuntimeStateVerifier::calculateLatestStateRoot(runtime);

        audit.checked();
        if (!latestStateRoot.has_value()) {
            return audit.fail("Latest state root is absent.");
        }
    } catch (const std::exception& error) {
        return audit.fail(std::string("Latest state root calculation failed: ") + error.what());
    }

    audit.checked();
    if (!runtime.peerManager().isValid()) {
        return audit.fail("Peer manager is invalid.");
    }

    return ProtocolInvariantCheckResult::passed(
        audit.count() + penaltyLedgerCheck.checkedInvariantCount()
    );
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkRuntimeAgainstManifest(
    const NodeRuntime& runtime,
    const NodeRuntimeManifest& manifest
) {
    return checkManifestImpl(runtime, manifest, nullptr);
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkManifestImpl(
    const NodeRuntime& runtime, const NodeRuntimeManifest& manifest,
    const crypto::Hash256* replayedRoot
) {
    if (replayedRoot && *replayedRoot != manifest.latestStateRoot()) {
        return ProtocolInvariantCheckResult::failed("Replayed root differs from manifest.", 1);
    }
    ProtocolInvariantCheckResult runtimeCheck =
        checkRuntimeImpl(runtime, replayedRoot);

    if (!runtimeCheck.passed()) {
        return runtimeCheck;
    }

    InvariantAudit audit;

    const RuntimeStateVerificationResult manifestVerification = replayedRoot
        ? RuntimeStateVerifier::verifyLiveManifest(manifest, runtime)
        : RuntimeStateVerifier::verifyManifestMatchesRuntime(manifest, runtime);

    audit.checked();
    if (!manifestVerification.verified()) {
        return audit.fail(manifestVerification.reason());
    }

    audit.checked();
    if (manifest.validatorCount() != runtime.validatorRegistry().activeCount()) {
        return audit.fail("Manifest validator count does not match active registry count.");
    }

    audit.checked();
    if (manifest.peerCount() != runtime.peerManager().size()) {
        return audit.fail("Manifest peer count does not match peer manager.");
    }

    audit.checked();
    if (runtime.finalizationRegistry().highestFinalizedHeight() >
        manifest.latestBlockHeight()) {
        return audit.fail("Finalized height exceeds manifest latest height.");
    }

    return ProtocolInvariantCheckResult::passed(
        runtimeCheck.checkedInvariantCount() + audit.count()
    );
}

ProtocolInvariantCheckResult ProtocolInvariantChecker::checkPenaltyLedger(
    const consensus::ValidatorPenaltyLedger& ledger
) {
    InvariantAudit audit;

    audit.checked();
    if (!ledger.isValid()) {
        return audit.fail("Penalty ledger is invalid.");
    }

    std::set<crypto::Hash256> evidenceIds;
    std::set<crypto::Hash256> penaltyIds;

    utils::Amount totalSlash;

    for (const consensus::ValidatorPenaltyDecision& decision :
         ledger.allDecisions()) {
        audit.checked();
        if (!decision.isValid()) {
            return audit.fail("Penalty ledger contains an invalid decision.");
        }

        if (!evidenceIds.insert(decision.evidenceId()).second) {
            return audit.fail("Slashable evidence produced more than one penalty decision.");
        }

        if (!penaltyIds.insert(decision.penaltyId()).second) {
            return audit.fail("Penalty decision appears more than once.");
        }

        const auto next = totalSlash.tryAdd(
            utils::Amount::fromRawUnits(decision.slashAmountRawUnits()));
        if (!next) {
            return audit.fail("Penalty ledger slash accounting overflowed.");
        }
        totalSlash = *next;
    }

    return ProtocolInvariantCheckResult::passed(audit.count());
}

} // namespace nodo::node
