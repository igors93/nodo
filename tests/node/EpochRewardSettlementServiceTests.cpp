#include "consensus/QuorumThreshold.hpp"
#include "core/LedgerRecord.hpp"
#include "crypto/Address.hpp"
#include "economics/EpochEmissionPolicy.hpp"
#include "economics/EpochRewardDistributor.hpp"
#include "economics/EpochRewardLedgerBuilder.hpp"
#include "economics/ValidationWorkRecord.hpp"
#include "economics/ValidatorScoreRecord.hpp"
#include "node/EpochParticipation.hpp"
#include "node/EpochRewardSettlementService.hpp"
#include "node/NodeRuntime.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "../common/AuthenticatedCheckpointFixture.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace nodo;

constexpr std::int64_t kTimestamp = 1900000000;

void requireCondition(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

std::vector<core::LedgerRecord> canonicalRecords() {
    const economics::ValidationWorkRecord work(
        "validator-a", 1, economics::ValidationWorkType::CONSENSUS_VOTE,
        economics::ValidationWorkResult::ACCEPTED, nodo::test::testHash("epoch-end-hash"),
        nodo::test::testHash("epoch-vote-evidence"), 100, kTimestamp
    );
    const economics::ValidatorScoreRecord score(
        "validator-a", 1, 0, 100,
        economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
        nodo::test::testHash("epoch-uptime-evidence"), kTimestamp
    );
    const economics::EpochRewardDistribution distribution =
        economics::EpochRewardDistributor::distribute(
            1, 1, 43200, utils::Amount::fromNodo(36500), utils::Amount(), 100,
            economics::EpochEmissionPolicy::developmentDefaultPolicy(),
            {work}, {score}, nodo::test::testHash("epoch-end-hash"), kTimestamp
        );
    std::vector<core::LedgerRecord> records = {
        core::LedgerRecord::fromValidationWorkRecord(work, kTimestamp),
        core::LedgerRecord::fromValidatorScoreRecord(score, kTimestamp)
    };
    const auto rewardRecords = economics::EpochRewardLedgerBuilder::buildLedgerRecords(
        distribution, kTimestamp
    );
    records.insert(records.end(), rewardRecords.records().begin(), rewardRecords.records().end());
    return records;
}

void testCanonicalBundleCreditsAccountAndSupply() {
    const node::EpochRewardSettlement settlement =
        node::EpochRewardSettlementService::settleCanonicalRecords(
            43201, kTimestamp, canonicalRecords(),
            utils::Amount::fromNodo(36500), core::AccountStateView()
        );
    requireCondition(settlement.isValid(), "Canonical epoch settlement should be valid.");
    requireCondition(settlement.totalMinted() == utils::Amount::fromNodo(4),
        "Epoch emission must be bounded to one 4%-annualized epoch.");
    requireCondition(
        settlement.updatedAccounts().accountOrDefault("validator-a").balance() ==
            settlement.totalMinted(),
        "Canonical GenesisReward must credit the rewarded validator account."
    );
}

void testIncompleteBundleIsRejected() {
    std::vector<core::LedgerRecord> records = canonicalRecords();
    records.pop_back();
    bool rejected = false;
    try {
        (void)node::EpochRewardSettlementService::settleCanonicalRecords(
            43201, kTimestamp, records,
            utils::Amount::fromNodo(36500), core::AccountStateView()
        );
    } catch (const std::exception&) {
        rejected = true;
    }
    requireCondition(rejected, "Incomplete epoch reward bundles must be rejected.");
}

void testUnexpectedRecordsAreNotMissingHistory() {
    const core::Block premature(1, test::testHash("epoch-parent"), canonicalRecords(),
                                kTimestamp, test::testHash("state"), test::testHash("receipts"));
    bool unavailable = true;
    std::string detail;
    requireCondition(!node::EpochRewardSettlementService::candidateRecordsMatch(
                         node::NodeRuntime{}, premature, detail, &unavailable) &&
                     !unavailable && detail.find("settlement boundary") != std::string::npos,
                     "An early settlement must be rejected independently of local history.");
}

template <typename Action>
void requireRejected(Action action, const std::string& message) {
    try {
        action();
    } catch (const std::exception&) {
        return;
    }
    throw std::runtime_error(message);
}

void testSettlementAtPinnedEpochEnd() {
    constexpr auto length = node::NODO_VALIDATOR_EPOCH_BLOCKS;
    const auto header = test::authenticatedHeader(2 * length);
    const auto genesis = config::GenesisRegistry::get("localnet").genesis();
    const auto& network = genesis.networkParameters();
    const p2p::PeerInfo peer("epoch-node", "127.0.0.1:9000", network.protocolVersion(), 0, kTimestamp);
    const auto runtime = header.replayBase()->start(node::NodeRuntimeConfig(genesis, peer, 8));
    const auto& epoch = header.replayBase()->epoch();
    const auto& sets = runtime.validatorSetHistory();
    const auto supply = runtime.supplyState().latestSupply();
    const auto height = header.height() + 1;
    const auto when = kTimestamp + 1;
    const auto reward = node::EpochRewardSettlementService::buildForCandidate(runtime, height, when);
    requireCondition(reward.isValid() && !reward.canonicalRecords().empty() &&
                         !runtime.blockchain().blockByHeight(header.height()),
                     "A checkpoint on the epoch end must settle without a block body.");
    const auto candidate = [&](const auto& records) {
        return core::Block(height, core::BlockParent::block(header.hash()), records, when,
                           test::testHash("state"), test::testHash("receipts"));
    };
    const auto block = candidate(reward.canonicalRecords());
    node::EpochRewardSettlementService::verifySettlement(epoch, block, supply, network.chainId(), sets);
    std::string reason;
    requireCondition(node::EpochRewardSettlementService::candidateRecordsMatch(runtime, block, reason) &&
                         node::EpochRewardSettlementService::finalizedRecordsMatch(runtime, block, supply, reason),
                     "Production, voting and audit disagree on a checkpoint settlement. " + reason);
    auto shortBundle = reward.canonicalRecords();
    shortBundle.pop_back();
    requireRejected([&] {
        node::EpochRewardSettlementService::verifySettlement(
            epoch, candidate(shortBundle), supply, network.chainId(), sets);
    }, "Checkpoint replay accepted an incomplete reward distribution.");
    const auto bytes = epoch.encode();
    const auto restored = node::EpochCheckpoint::decode(bytes);
    restored.verify(header.height(), header.hash(), sets, header.quorumCertificate());
    restored.verifyScoreOwners(runtime.stakingRegistry());
    requireRejected([&] { restored.verifyScoreOwners(node::StakingRegistry::backed()); },
                    "A score was restored without a funded validator.");
    const auto work = restored.settlement(network.chainId(), sets, when);
    requireCondition(work.targetWorkWeight() == length * 2 &&
                         work.acceptedWorkWeight() == work.targetWorkWeight() &&
                         work.scoreRecords().front().previousScore() == 72,
                     "Settlement discarded checkpoint participation or scores.");
    requireRejected([&] { (void)node::EpochCheckpoint::decode(bytes + "x"); },
                    "Epoch checkpoint accepted trailing bytes.");
    requireRejected([&] { (void)node::EpochCheckpoint::decode(bytes.substr(0, bytes.size() - 1)); },
                    "Epoch checkpoint accepted truncation.");
    auto tampered = bytes;
    tampered.back() = 2;
    requireRejected([&] {
        node::EpochCheckpoint::decode(tampered).verify(
            header.height(), header.hash(), sets, header.quorumCertificate());
    }, "Checkpoint accepted an altered participant bitmap.");
    tampered = bytes;
    tampered[13 + 1 + crypto::Address::PAYLOAD_SIZE] = 101;
    requireRejected([&] { (void)node::EpochCheckpoint::decode(tampered); },
                    "Epoch checkpoint accepted an out-of-range score.");
}

void testFinalizedParticipationAboveCheckpoint() {
    // Keep the synthetic base near the localnet archive segment limit.
    // Only the current epoch of bodies exists after the checkpoint.
    constexpr auto length = node::NODO_VALIDATOR_EPOCH_BLOCKS;
    constexpr std::uint64_t epoch = 97;
    constexpr auto base = (epoch - 1) * length;
    const auto header = test::authenticatedHeader(base);
    auto chain = core::Blockchain::fromCheckpoint(header);
    auto history = header.replayBase()->state().validatorSetHistory;
    const auto validators = history.setAt(base + 1);
    const auto addresses = validators.eligibleValidatorAddresses();
    requireCondition(addresses.size() == 1, "Expected one localnet validator.");
    const auto& address = addresses.front();
    const auto weight = validators.totalConsensusWeight();
    const auto root = validators.validatorSetRoot();
    // Participation reads signer identities from already admitted records.
    // Reuse structural signature material without signing 43,200 more votes.
    const auto& signature = header.quorumCertificate().aggregateSignature();
    consensus::BlockFinalizationRegistry finality;
    finality.resetFromCheckpoint(header);
    const auto filler = canonicalRecords().front();
    const auto score = core::LedgerRecord::fromValidatorScoreRecord(
        economics::ValidatorScoreRecord(
            address, epoch - 1, 72, 72, economics::ValidatorScoreReason::CONSISTENT_VALIDATION,
            test::testHash("prior-uptime"), kTimestamp + 1),
        kTimestamp + 1);
    node::EpochCheckpoint continued;
    serialization::CanonicalWriter transcript;
    auto append = [&](const core::LedgerRecord& record) {
        const auto height = chain.nextHeight();
        const auto now = chain.tipTimestamp() + 1;
        const auto parent = chain.tipHash();
        const core::Block block(height, core::BlockParent::block(parent), {record}, now, root, root);
        const consensus::QuorumCertificate qc(
            height, block.hash(), parent, 1, consensus::QuorumThreshold::requiredWeight(weight),
            weight, weight, root, {1}, {now}, consensus::VoteReason::precommit(), signature);
        // Reproduce the historical evidence preimage from finalized
        // references independently of the new checkpoint implementation.
        transcript.writeUInt64(height);
        transcript.writeUInt64(qc.round());
        transcript.writeHash(block.hash());
        if (continued.height()) {
            continued.append("participation-chain", block, validators, qc);
        }
        chain.addBlock(block);
        requireCondition(history.recordSet(height, validators), "Missing epoch validator set.");
        requireCondition(finality.registerFinalizedBlock(consensus::FinalizedBlockRecord(
            height, block.hash(), parent, 1, now, qc)).success(), "Missing epoch finality.");
    };
    append(score);
    for (std::uint64_t h = base + 2; h <= base + length; ++h) {
        append(filler);
        if (h == base + 8) {
            const auto prefix = node::EpochCheckpoint::capture(
                "participation-chain", chain, history, finality, h);
            continued = node::EpochCheckpoint::decode(prefix.encode());
            continued.verify(h, chain.tipHash(), history,
                             finality.findRecordForHeight(h)->quorumCertificate());
            requireRejected([&] {
                continued.append("participation-chain", chain.latestBlock(), validators,
                                 finality.findRecordForHeight(h)->quorumCertificate());
            }, "Duplicate participation update was accepted.");
            requireRejected([&] { (void)continued.settlement("participation-chain", history, kTimestamp); },
                            "Incomplete participation was settled.");
        }
    }
    const auto settlementHeight = chain.nextHeight();
    requireCondition(node::EpochRewardSettlementService::settledEpochForHeight(
                         settlementHeight) == epoch,
                     "Settlement must use the finalized height above the checkpoint.");
    const auto participation = node::EpochParticipation::build(
        epoch, base + 1, base + length, "participation-chain", chain, history,
        finality, chain.tipTimestamp() + 1);
    requireCondition(participation.isValid() && participation.startBlock() == base + 1 &&
                     participation.endBlock() == base + length &&
                     participation.acceptedWorkWeight() == length * 2 &&
                     participation.targetWorkWeight() == length * 2 &&
                     participation.scoreRecords().size() == 1 &&
                     participation.scoreRecords().front().previousScore() == 72 &&
                     participation.scoreRecords().front().newScore() == 100,
                     "The complete suffix must preserve the latest available validator score.");

    serialization::CanonicalWriter evidence;
    evidence.writeUInt64(epoch);
    serialization::writeAccount(evidence, address);
    evidence.writeString(transcript.byteString());
    requireCondition(participation.workRecords().size() == 2, "Lost proposal or vote work.");
    for (const auto& record : participation.workRecords()) {
        const auto domain = record.workType() == economics::ValidationWorkType::CONSENSUS_VOTE
                              ? "EPOCH/VOTES" : "EPOCH/PROPOSALS";
        requireCondition(record.evidenceHash() == crypto::taggedHash(domain, evidence.byteString()),
                         "Settlement changed the historical participation commitment.");
    }
    const auto afterResume = continued.settlement("participation-chain", history, chain.tipTimestamp() + 1);
    const auto reference = participation.ledgerRecords(chain.tipTimestamp() + 1);
    const auto resumed = afterResume.ledgerRecords(chain.tipTimestamp() + 1);
    requireCondition(reference.size() == resumed.size(), "Epoch continuation lost work records.");
    for (std::size_t i = 0; i < reference.size(); ++i) {
        requireCondition(reference[i].id() == resumed[i].id(),
                         "Checkpoint continuation changed the original ordered evidence digest.");
    }

    const auto later = test::authenticatedHeader(base + 8);
    chain = core::Blockchain::fromCheckpoint(later);
    finality.resetFromCheckpoint(later);
    history = later.replayBase()->state().validatorSetHistory;
    continued = {};
    append(filler);
    const auto partial = node::EpochParticipation::build(
        epoch, base + 1, later.height() + 1, "participation-chain",
        chain, history, finality, chain.tipTimestamp() + 1);
    requireCondition(partial.acceptedWorkWeight() == 18 &&
                         partial.scoreRecords().front().previousScore() == 72,
                     "The pinned partial epoch must carry its eight rounds and historical score.");
}

void testEpochRangeCannotWrap() {
    const auto last = std::numeric_limits<std::uint64_t>::max();
    const auto finalEpoch = node::ValidatorLifecycle::epochIndexForBlock(last);
    requireCondition(last - node::ValidatorLifecycle::epochStartBlock(finalEpoch) <
                         node::NODO_VALIDATOR_EPOCH_BLOCKS,
                     "Final epoch start must remain a real block height.");
    bool overflow = false;
    try {
        (void)node::ValidatorLifecycle::epochEndBlock(finalEpoch);
    } catch (const std::overflow_error&) {
        overflow = true;
    }
    requireCondition(overflow, "An unrepresentable epoch end must not wrap to genesis.");
}

} // namespace

int main() {
    try {
        testCanonicalBundleCreditsAccountAndSupply();
        testIncompleteBundleIsRejected();
        testUnexpectedRecordsAreNotMissingHistory();
        testSettlementAtPinnedEpochEnd();
        testFinalizedParticipationAboveCheckpoint();
        testEpochRangeCannotWrap();
        std::cout << "Epoch reward settlement service tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Epoch reward settlement service tests failed: " << error.what() << '\n';
        return 1;
    }
}
