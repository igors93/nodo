#include "node/EpochParticipation.hpp"

#include "consensus/ProposerSchedule.hpp"
#include "crypto/Hash256.hpp"
#include "node/ProtectionRewards.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace nodo::node {

namespace {

struct ParticipationCounter {
    std::uint64_t eligibleRounds = 0;
    std::uint64_t acceptedVotes = 0;
    std::uint64_t acceptedProposals = 0;
    serialization::CanonicalWriter voteEvidence;
    serialization::CanonicalWriter proposalEvidence;
};

std::uint64_t checkedAdd(
    std::uint64_t left,
    std::uint64_t right,
    const char* context
) {
    if (left > std::numeric_limits<std::uint64_t>::max() - right) {
        throw std::overflow_error(std::string(context) + " overflow.");
    }
    return left + right;
}

// H(domain, epoch || validator || evidence bytes).
crypto::Hash256 evidenceDigest(
    std::string_view domain,
    std::uint64_t epoch,
    const std::string& validatorAddress,
    const serialization::CanonicalWriter& evidence
) {
    serialization::CanonicalWriter writer;
    writer.writeUInt64(epoch);
    serialization::writeAccount(writer, validatorAddress);
    writer.writeString(evidence.byteString());
    return crypto::taggedHash(domain, writer.byteString());
}

void writeRoundReference(
    serialization::CanonicalWriter& writer,
    const consensus::FinalizedBlockRecord& finalized
) {
    writer.writeUInt64(finalized.blockIndex());
    writer.writeUInt64(finalized.round());
    writer.writeHash(finalized.blockHash());
}

std::map<std::string, std::int32_t> previousScores(
    const core::Blockchain& blockchain,
    std::uint64_t beforeEpoch,
    const std::map<std::string, ParticipationCounter>& participants
) {
    std::map<std::string, std::int32_t> result;
    // The first block of epoch N settles N-1. Scan backwards only through
    // available settlements so historical audits never read later scores.
    for (auto height = ValidatorLifecycle::epochStartBlock(beforeEpoch);
         height > NODO_VALIDATOR_EPOCH_BLOCKS && height > blockchain.baseHeight();
         height -= NODO_VALIDATOR_EPOCH_BLOCKS) {
        const std::optional<core::Block> settledBlock =
            blockchain.blockByHeight(height);
        if (!settledBlock.has_value()) {
            throw std::logic_error("Missing validator score history at height " +
                                   std::to_string(height) + ".");
        }
        for (const core::LedgerRecord& ledgerRecord : settledBlock->records()) {
            if (ledgerRecord.type() != core::LedgerRecordType::VALIDATOR_SCORE) continue;
            const economics::ValidatorScoreRecord record =
                economics::ValidatorScoreRecord::decode(ledgerRecord.payload());
            if (!record.isValid() || record.epoch() != (height - 1) / NODO_VALIDATOR_EPOCH_BLOCKS) {
                throw std::logic_error("Invalid validator score history at height " +
                                       std::to_string(height) + ".");
            }
            if (participants.contains(record.validatorAddress())) {
                result.try_emplace(record.validatorAddress(), record.newScore());
            }
        }
        if (result.size() == participants.size()) {
            return result;
        }
    }
    // A zero initial score is justified only if no earlier settlement could
    // have recorded this validator in the unavailable prefix.
    if (blockchain.baseHeight() > NODO_VALIDATOR_EPOCH_BLOCKS &&
        result.size() != participants.size()) {
        throw std::logic_error(
            "Cannot establish previous validator scores from the available checkpoint history.");
    }
    return result;
}

std::uint32_t checkedWorkWeight(std::uint64_t value) {
    if (value == 0 || value > std::numeric_limits<std::uint32_t>::max()) {
        throw std::overflow_error("Epoch aggregate work weight exceeds ledger capacity.");
    }
    return static_cast<std::uint32_t>(value);
}

} // namespace

EpochParticipationSnapshot::EpochParticipationSnapshot()
    : m_epoch(0), m_startBlock(0), m_endBlock(0), m_targetWorkWeight(0) {}

EpochParticipationSnapshot::EpochParticipationSnapshot(
    std::uint64_t epoch,
    std::uint64_t startBlock,
    std::uint64_t endBlock,
    std::uint64_t targetWorkWeight,
    std::vector<economics::ValidationWorkRecord> workRecords,
    std::vector<economics::ValidatorScoreRecord> scoreRecords
) : m_epoch(epoch),
    m_startBlock(startBlock),
    m_endBlock(endBlock),
    m_targetWorkWeight(targetWorkWeight),
    m_workRecords(std::move(workRecords)),
    m_scoreRecords(std::move(scoreRecords)) {}

std::uint64_t EpochParticipationSnapshot::epoch() const { return m_epoch; }
std::uint64_t EpochParticipationSnapshot::startBlock() const { return m_startBlock; }
std::uint64_t EpochParticipationSnapshot::endBlock() const { return m_endBlock; }
std::uint64_t EpochParticipationSnapshot::targetWorkWeight() const { return m_targetWorkWeight; }
const std::vector<economics::ValidationWorkRecord>& EpochParticipationSnapshot::workRecords() const { return m_workRecords; }
const std::vector<economics::ValidatorScoreRecord>& EpochParticipationSnapshot::scoreRecords() const { return m_scoreRecords; }

std::uint64_t EpochParticipationSnapshot::acceptedWorkWeight() const {
    std::uint64_t total = 0;
    for (const auto& record : m_workRecords) {
        if (record.contributesToReward()) {
            total = checkedAdd(total, record.workWeight(), "Accepted epoch work");
        }
    }
    return total;
}

std::vector<core::LedgerRecord> EpochParticipationSnapshot::ledgerRecords(
    std::int64_t timestamp
) const {
    if (!isValid() || timestamp <= 0) {
        throw std::invalid_argument("Cannot create ledger records from invalid epoch participation.");
    }
    std::vector<core::LedgerRecord> records;
    records.reserve(m_workRecords.size() + m_scoreRecords.size());
    for (const auto& record : m_workRecords) {
        records.push_back(core::LedgerRecord::fromValidationWorkRecord(record, timestamp));
    }
    for (const auto& record : m_scoreRecords) {
        records.push_back(core::LedgerRecord::fromValidatorScoreRecord(record, timestamp));
    }
    return records;
}

bool EpochParticipationSnapshot::isValid() const {
    if (m_epoch == 0 || m_startBlock == 0 || m_endBlock < m_startBlock ||
        m_targetWorkWeight == 0 || m_scoreRecords.empty()) {
        return false;
    }
    std::set<std::string> workKeys;
    std::set<crypto::Hash256> evidence;
    for (const auto& record : m_workRecords) {
        if (!record.isValid() || record.epoch() != m_epoch ||
            !record.contributesToReward() ||
            !workKeys.insert(record.validatorAddress() + ":" +
                economics::validationWorkTypeToString(record.workType())).second ||
            !evidence.insert(record.evidenceHash()).second) {
            return false;
        }
    }
    std::set<std::string> scored;
    for (const auto& record : m_scoreRecords) {
        if (!record.isValid() || record.epoch() != m_epoch ||
            !scored.insert(record.validatorAddress()).second) {
            return false;
        }
    }
    try {
        return acceptedWorkWeight() <= m_targetWorkWeight;
    } catch (const std::exception&) {
        return false;
    }
}

EpochParticipationSnapshot EpochParticipation::build(
    std::uint64_t epoch,
    std::uint64_t startBlock,
    std::uint64_t endBlock,
    const std::string& chainId,
    const core::Blockchain& blockchain,
    const core::ValidatorSetHistory& validatorSetHistory,
    const consensus::BlockFinalizationRegistry& finalizationRegistry,
    std::int64_t settlementTimestamp
) {
    if (epoch == 0 || startBlock == 0 || endBlock < startBlock || chainId.empty() ||
        settlementTimestamp <= 0 || blockchain.empty() || !blockchain.isTipValid() ||
        ValidatorLifecycle::epochIndexForBlock(startBlock) != epoch ||
        ValidatorLifecycle::epochIndexForBlock(endBlock) != epoch ||
        !validatorSetHistory.isValid() || !finalizationRegistry.isTipValid()) {
        throw std::invalid_argument("Invalid context for epoch participation reconstruction.");
    }
    if (startBlock <= blockchain.baseHeight() || endBlock > blockchain.tipHeight() ||
        finalizationRegistry.baseHeight() != blockchain.baseHeight() ||
        endBlock > finalizationRegistry.highestFinalizedHeight()) {
        throw std::logic_error("Epoch participation requires finalized blocks at heights " +
                               std::to_string(startBlock) + " through " +
                               std::to_string(endBlock) + ".");
    }

    std::map<std::string, ParticipationCounter> counters;
    std::uint64_t targetWorkWeight = 0;

    crypto::Hash256 evidenceBlockHash;
    for (auto parent = startBlock - 1; parent < endBlock; ++parent) {
        const auto height = parent + 1;
        if (!validatorSetHistory.hasSet(height)) {
            throw std::logic_error("Validator set history is missing epoch height " + std::to_string(height) + ".");
        }
        const std::optional<consensus::FinalizedBlockRecord> finalized =
            finalizationRegistry.findRecordForHeight(height);
        const std::optional<core::Block> block = blockchain.blockByHeight(height);
        if (!finalized || !block || block->index() != height ||
            !finalized->matchesBlock(*block) ||
            finalized->quorumCertificate().decision() != consensus::ValidatorVoteDecision::PRECOMMIT) {
            throw std::logic_error("Finalization evidence is missing or inconsistent at height " + std::to_string(height) + ".");
        }

        const core::ValidatorRegistry& validators = validatorSetHistory.setAt(height);
        const std::uint64_t roundOpportunities = std::max<std::uint64_t>(finalized->round(), 1U);
        for (const std::string& address : validators.eligibleValidatorAddresses()) {
            ParticipationCounter& counter = counters[address];
            counter.eligibleRounds = checkedAdd(
                counter.eligibleRounds, roundOpportunities, "Validator round opportunities"
            );
            targetWorkWeight = checkedAdd(
                targetWorkWeight, roundOpportunities, "Epoch target work"
            );
        }

        const std::string proposer = consensus::ProposerSchedule::selectProposer(
            validators, chainId, height, finalized->round()
        );
        if (proposer.empty()) {
            throw std::logic_error("Finalized block has no deterministic proposer.");
        }
        ParticipationCounter& proposerCounter = counters[proposer];
        proposerCounter.acceptedProposals = checkedAdd(
            proposerCounter.acceptedProposals, 1, "Accepted proposals"
        );
        writeRoundReference(proposerCounter.proposalEvidence, *finalized);
        targetWorkWeight = checkedAdd(targetWorkWeight, 1, "Epoch target work");

        const std::optional<std::vector<std::string>> resolvedSigners =
            finalized->quorumCertificate().resolveSigners(validators);
        if (!resolvedSigners.has_value()) {
            throw std::logic_error("Finalized certificate contains invalid epoch voter bitmap.");
        }
        std::set<std::string> voters;
        for (const std::string& signerAddress : *resolvedSigners) {
            if (!voters.insert(signerAddress).second ||
                !validators.isEligibleForConsensus(signerAddress)) {
                throw std::logic_error("Finalized certificate contains invalid epoch voter evidence.");
            }
            ParticipationCounter& counter = counters[signerAddress];
            counter.acceptedVotes = checkedAdd(counter.acceptedVotes, 1, "Accepted votes");
            writeRoundReference(counter.voteEvidence, *finalized);
        }
        evidenceBlockHash = block->hash();
    }

    const auto priorScores = previousScores(blockchain, epoch, counters);
    std::vector<economics::ValidationWorkRecord> workRecords;
    std::vector<economics::ValidatorScoreRecord> scoreRecords;
    scoreRecords.reserve(counters.size());

    for (auto& [address, counter] : counters) {
        if (counter.acceptedProposals > 0) {
            workRecords.emplace_back(
                address, epoch, economics::ValidationWorkType::VALIDATE_BLOCK,
                economics::ValidationWorkResult::ACCEPTED, evidenceBlockHash,
                evidenceDigest(
                    "EPOCH/PROPOSALS", epoch, address, counter.proposalEvidence),
                checkedWorkWeight(counter.acceptedProposals), settlementTimestamp
            );
        }
        if (counter.acceptedVotes > 0) {
            workRecords.emplace_back(
                address, epoch, economics::ValidationWorkType::CONSENSUS_VOTE,
                economics::ValidationWorkResult::ACCEPTED, evidenceBlockHash,
                evidenceDigest(
                    "EPOCH/VOTES", epoch, address, counter.voteEvidence),
                checkedWorkWeight(counter.acceptedVotes), settlementTimestamp
            );
        }
        const auto prior = priorScores.find(address);
        const std::int32_t oldScore = prior == priorScores.end() ? 0 : prior->second;
        const std::int32_t newScore = static_cast<std::int32_t>(
            ProtectionRewards::epochParticipationPercent(
                counter.acceptedVotes, counter.eligibleRounds
            )
        );
        serialization::CanonicalWriter uptime;
        uptime.writeUInt64(counter.acceptedVotes);
        uptime.writeUInt64(counter.eligibleRounds);
        scoreRecords.emplace_back(
            address, epoch, oldScore, newScore,
            newScore >= oldScore
                ? economics::ValidatorScoreReason::CONSISTENT_VALIDATION
                : economics::ValidatorScoreReason::MISSED_CHALLENGE,
            evidenceDigest("EPOCH/UPTIME", epoch, address, uptime),
            settlementTimestamp
        );
    }

    std::sort(workRecords.begin(), workRecords.end(), [](const auto& left, const auto& right) {
        if (left.validatorAddress() != right.validatorAddress()) {
            return left.validatorAddress() < right.validatorAddress();
        }
        return economics::validationWorkTypeToString(left.workType()) <
               economics::validationWorkTypeToString(right.workType());
    });

    EpochParticipationSnapshot snapshot(
        epoch, startBlock, endBlock, targetWorkWeight,
        std::move(workRecords), std::move(scoreRecords)
    );
    if (!snapshot.isValid()) {
        throw std::logic_error("Epoch participation reconstruction produced an invalid snapshot.");
    }
    return snapshot;
}

} // namespace nodo::node
