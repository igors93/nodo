#include "node/EpochParticipation.hpp"

#include "consensus/ProposerSchedule.hpp"
#include "consensus/QuorumThreshold.hpp"
#include "crypto/Address.hpp"
#include "crypto/Hash256.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/ValidatorSetSchedule.hpp"
#include "node/ProtectionRewards.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace nodo::node {

namespace {

constexpr std::uint8_t kEpochVersion = 1;
constexpr std::size_t kScoreBytes = 1 + crypto::Address::PAYLOAD_SIZE + 1 + 8;
constexpr std::size_t kRoundBytes = 32 + 8 + 4;
constexpr std::size_t kHeaderBytes = 1 + 8 + 4 + 4;

void requireEpoch(bool ok, const char* detail) {
    if (!ok) throw std::invalid_argument(detail);
}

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

bool participated(const std::vector<std::uint8_t>& bitmap, std::size_t index) {
    return (bitmap[index / 8] & (1U << (index % 8))) != 0;
}

class Electorate {
public:
    explicit Electorate(const core::ValidatorRegistry& validators)
        : addresses(validators.eligibleValidatorAddresses()),
          total(validators.totalConsensusWeight()),
          required(consensus::QuorumThreshold::requiredWeight(total)) {
        for (const auto& address : addresses) {
            weights.push_back(validators.consensusWeightFor(address));
        }
    }

    std::uint64_t checkBitmap(const std::vector<std::uint8_t>& bitmap) const {
        requireEpoch(consensus::QuorumCertificate::isBitmapCanonicalForCount(bitmap, weights.size()),
                     "Noncanonical participation bitmap.");
        std::uint64_t signedWeight = 0;
        for (std::size_t i = 0; i < weights.size(); ++i) {
            if (participated(bitmap, i)) {
                signedWeight = checkedAdd(signedWeight, weights[i], "Participation quorum weight");
            }
        }
        requireEpoch(signedWeight >= required, "Participation row is missing quorum.");
        return signedWeight;
    }

    void checkCertificate(const consensus::QuorumCertificate& qc,
                          const core::ValidatorRegistry& validators) const {
        requireEpoch(qc.decision() == consensus::ValidatorVoteDecision::PRECOMMIT &&
                         qc.isStructurallyValid() && qc.validatorSetRoot() == validators.validatorSetRoot() &&
                         qc.totalVotingWeight() == total && qc.requiredVotingWeight() == required &&
                         qc.signedVotingWeight() == checkBitmap(qc.signerBitmap()),
                     "Certificate does not match the finalized epoch.");
    }

    std::vector<std::string> addresses;

private:
    std::uint64_t total;
    std::uint64_t required;
    std::vector<std::uint64_t> weights;
};

void requireCompleteScores(const core::Block& block, const core::ValidatorSetHistory& history) {
    const auto parent = block.index() - 1;
    if (!parent || parent % NODO_VALIDATOR_EPOCH_BLOCKS) return;
    const auto expected = history.setAt(parent).eligibleValidatorAddresses();
    std::set<std::string> keys(expected.begin(), expected.end());
    for (const auto& record : block.records()) {
        if (record.type() == core::LedgerRecordType::VALIDATOR_SCORE) {
            const auto score = economics::ValidatorScoreRecord::decode(record.payload());
            requireEpoch(keys.erase(score.validatorAddress()) == 1, "Unexpected settlement score.");
        }
    }
    requireEpoch(keys.empty(), "Incomplete validator score history.");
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

struct EpochCheckpoint::Prefix {
    std::size_t count = 0;
    Round tip;
    crypto::Hash256 previousHash;
    mutable std::mutex mutex;
    mutable std::function<EpochCheckpoint()> restore;
    mutable EpochCheckpoint verified;

    const EpochCheckpoint& read() const {
        std::lock_guard lock(mutex);
        if (restore) {
            verified = restore();
            restore = {};
        }
        return verified;
    }
};

const EpochCheckpoint::Scores& EpochCheckpoint::scores() const {
    return m_prefix ? m_prefix->read().m_scores : m_scores;
}

const EpochCheckpoint::Round& EpochCheckpoint::lastRound() const {
    if (m_tail) return *m_tail->back();
    if (m_prefix) return m_prefix->tip;
    throw std::logic_error("Empty epoch has no block hash.");
}

const crypto::Hash256& EpochCheckpoint::blockHash() const {
    return lastRound().hash;
}

std::size_t EpochCheckpoint::roundCount() const {
    return (m_prefix ? m_prefix->count : 0) +
           m_fullPages.size() * kRoundsPerPage + (m_tail ? m_tail->size() : 0);
}

void EpochCheckpoint::appendRound(Round row) {
    auto page = std::make_shared<RoundPage>();
    page->reserve(kRoundsPerPage);
    if (m_tail && m_tail->size() < kRoundsPerPage)
        page->insert(page->end(), m_tail->begin(), m_tail->end());
    page->push_back(std::make_shared<const Round>(std::move(row)));
    if (m_tail && m_tail->size() == kRoundsPerPage) m_fullPages.push_back(m_tail);
    m_tail = std::move(page);
}

// Keep all wire encodings and evidence in height order, independent of page
// boundaries. Settlement makes one sequential pass per validator.
template <class Visit>
void EpochCheckpoint::visitRounds(std::size_t begin, Visit visit) const {
    std::size_t first = 0;
    if (m_prefix) {
        first = m_prefix->count;
        if (begin < first) m_prefix->read().visitRounds(begin, visit);
    }
    const auto visitPage = [&](const RoundPage& page) {
        for (auto i = std::max(begin, first); i < first + page.size(); ++i)
            visit(i, *page[i - first]);
        first += page.size();
    };
    for (const auto& page : m_fullPages) visitPage(*page);
    if (m_tail) visitPage(*m_tail);
}

bool EpochCheckpoint::matchesTip(std::uint64_t height, const crypto::Hash256& hash,
                                 const consensus::QuorumCertificate& qc) const {
    if (!height || m_height != height || (!m_tail && !m_prefix) ||
        roundCount() != (height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS + 1 ||
        qc.blockIndex() != height || qc.blockHash() != hash ||
        qc.decision() != consensus::ValidatorVoteDecision::PRECOMMIT)
        return false;
    const auto& tip = lastRound();
    if (tip.hash != hash || tip.round != qc.round() || tip.bitmap != qc.signerBitmap()) return false;
    if (!m_tail) return m_prefix && m_prefix->previousHash == qc.previousHash();
    if (m_tail->size() > 1)
        return (*m_tail)[m_tail->size() - 2]->hash == qc.previousHash();
    if (!m_fullPages.empty()) return m_fullPages.back()->back()->hash == qc.previousHash();
    return !m_prefix || m_prefix->tip.hash == qc.previousHash();
}

crypto::Hash256 EpochCheckpoint::scoreDigest() const {
    serialization::CanonicalWriter writer;
    for (const auto& [address, score] : scores()) {
        serialization::writeAccount(writer, address);
        writer.writeUInt8(score.value);
        writer.writeUInt64(score.epoch);
    }
    return crypto::taggedHash("LOCAL/EPOCH/SCORES/1", writer.byteString());
}

storage::EpochCursor EpochCheckpoint::extend(const crypto::Hash256& parent,
                                             std::uint64_t height, const Round& row) {
    serialization::CanonicalWriter writer;
    writer.writeHash(parent);
    writer.writeUInt64(height);
    writer.writeHash(row.hash);
    writer.writeUInt64(row.round);
    writer.writeBytes(row.bitmap);
    return {parent, crypto::taggedHash("LOCAL/EPOCH/ROUND/1", writer.byteString())};
}

storage::EpochCursor EpochCheckpoint::cursor() const {
    if (m_cursor) return *m_cursor;
    requireEpoch(m_height && roundCount(), "Empty participation has no cursor.");
    // A decoded pin or independently replayed epoch has no local metadata.
    storage::EpochCursor result{{}, scoreDigest()};
    const auto first = m_height - roundCount() + 1;
    visitRounds(0, [&](std::size_t i, const Round& row) {
        result = extend(result.digest, first + i, row);
    });
    return result;
}

EpochCheckpoint EpochCheckpoint::resume(
    const std::string& chainId, const std::string& network, const core::Blockchain& chain,
    const core::ValidatorSetHistory& history, const consensus::BlockFinalizationRegistry& finality,
    const std::optional<storage::EpochCursor>& saved
) {
    const auto height = chain.tipHeight();
    requireEpoch(!chainId.empty() && chain.isTipValid() && finality.isTipValid() &&
                     finality.matchesBase(chain) && finality.highestFinalizedHeight() == height,
                 "Epoch cursor requires a finalized tip.");
    if (!height) {
        requireEpoch(!saved, "Genesis cannot have an epoch cursor.");
        return {};
    }
    if (chain.tipIsCheckpoint()) {
        const auto base = chain.replayBase();
        requireEpoch(base && base->epoch().matchesTip(height, chain.tipHash(),
                         chain.checkpointHeader()->quorumCertificate()), "Invalid pinned epoch.");
        auto result = base->epoch();
        result.m_cursor = result.cursor();
        requireEpoch(!saved || saved == result.m_cursor, "Pinned epoch cursor mismatch.");
        return result;
    }
    const auto record = finality.findRecordForHeight(height);
    requireEpoch(record && record->matchesBlock(chain.latestBlock()) &&
                     record->isStructurallyValid(), "Missing epoch tip record.");
    const auto& qc = record->quorumCertificate();
    const auto restore = [chainId, network, chain, history, finality, height, saved] {
        // The local cursor is an integrity check, never authority for a payout.
        const auto context = crypto::ProtocolCryptoContext::fromNetworkName(network);
        auto result = capture(chainId, chain, history, finality, height, &context);
        result.m_cursor = result.cursor();
        requireEpoch(!saved || saved == result.m_cursor, "Finalized epoch prefix mismatch.");
        return result;
    };
    if (!saved) return restore(); // Upgrade a pre-cursor A/B slot once.
    auto prefix = std::make_shared<Prefix>();
    prefix->count = (height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS + 1;
    prefix->tip = {chain.tipHash(), qc.round(), qc.signerBitmap()};
    prefix->previousHash = qc.previousHash();
    requireEpoch(!saved->parent.isZero() && extend(saved->parent, height, prefix->tip) == *saved,
                 "Epoch cursor differs from the finalized QC.");
    prefix->restore = restore;
    EpochCheckpoint result;
    result.m_prefix = std::move(prefix);
    result.m_height = height;
    result.m_cursor = saved;
    return result;
}

void EpochCheckpoint::applyScores(const core::Block& block) {
    const auto epoch = (block.index() - 1) / NODO_VALIDATOR_EPOCH_BLOCKS;
    const bool settlement = epoch && (block.index() - 1) % NODO_VALIDATOR_EPOCH_BLOCKS == 0;
    std::map<std::string, Score> updates;
    for (const auto& record : block.records()) {
        if (record.type() != core::LedgerRecordType::VALIDATOR_SCORE) continue;
        const auto score = economics::ValidatorScoreRecord::decode(record.payload());
        const auto& key = score.validatorAddress();
        const auto previous = m_scores.find(key);
        requireEpoch(settlement && score.isValid() && score.epoch() == epoch &&
                         crypto::Address(key).isValid() && score.timestamp() == block.timestamp() &&
                         score.previousScore() == (previous == m_scores.end() ? 0 : previous->second.value) &&
                         updates.emplace(key, Score{static_cast<std::uint8_t>(score.newScore()), epoch}).second,
                     "Inconsistent validator score transition.");
    }
    requireEpoch(!settlement || !updates.empty(), "Missing validator scores in settlement block.");
    for (const auto& [address, score] : updates) m_scores.insert_or_assign(address, score);
}

void EpochCheckpoint::collect(const core::Block& block,
                              const core::ValidatorRegistry& validators,
                              const consensus::QuorumCertificate& qc) {
    requireEpoch(qc.blockIndex() == block.index() && qc.blockHash() == block.hash() &&
                     qc.previousHash() == block.previousHash() && qc.allVotesAtOrAfter(block.timestamp()),
                 "Epoch certificate does not cover the block.");
    Electorate(validators).checkCertificate(qc, validators);
    const auto offset = (block.index() - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    requireEpoch(!offset || roundCount() == offset, "Incomplete epoch participation prefix.");
    // Validation or allocation failure must leave even the epoch boundary
    // intact so the caller can retry with the previous settlement evidence.
    auto next = *this;
    next.m_cursor.reset();
    if (!offset) {
        next.m_scores = scores();
        next.m_prefix.reset();
        next.m_fullPages.clear();
        next.m_tail.reset();
    }
    next.applyScores(block);
    next.appendRound({block.hash(), qc.round(), qc.signerBitmap()});
    next.m_height = block.index();
    *this = std::move(next);
}

void EpochCheckpoint::append(const std::string& chainId, const core::Block& block,
                             const core::ValidatorRegistry& validators,
                             const consensus::QuorumCertificate& qc) {
    requireEpoch(!chainId.empty() && block.index() && block.index() - 1 == m_height &&
                     (!m_height || block.previousHash() == blockHash()),
                 "Epoch continuation requires consecutive blocks on the same fork.");
    auto next = *this;
    next.collect(block, validators, qc);
    const auto parent = next.roundCount() == 1 ? next.scoreDigest() : cursor().digest;
    next.m_cursor = extend(parent, block.index(), next.lastRound());
    *this = std::move(next);
}

EpochCheckpoint EpochCheckpoint::capture(
    const std::string& chainId, const core::Blockchain& blockchain,
    const core::ValidatorSetHistory& history,
    const consensus::BlockFinalizationRegistry& finality, std::uint64_t height,
    const crypto::ProtocolCryptoContext* verify
) {
    const auto base = blockchain.baseHeight();
    requireEpoch(!chainId.empty() && height && height >= base && height <= blockchain.tipHeight() &&
                     blockchain.isTipValid() && finality.matchesBase(blockchain) &&
                     finality.isTipValid() && height <= finality.highestFinalizedHeight() &&
                     history.hasSet(height) && history.isLatestChangeValid(NODO_VALIDATOR_EPOCH_BLOCKS),
                 "Cannot capture participation outside finalized history.");
    EpochCheckpoint result;
    if (base) {
        const auto pinned = blockchain.replayBase();
        requireEpoch(pinned && pinned->epoch().height() == base &&
                         pinned->epoch().blockHash() == blockchain.checkpointHeader()->hash(),
                     "Missing authenticated epoch continuation.");
        result = pinned->epoch();
        if (base == height) return result;
    }

    // Only the current epoch requires all of its certificates. Earlier
    // epochs have already committed their score updates in the first
    // block of each following epoch. Stream those blocks one at a time.
    const auto first = height - (height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    if (first > 1 && base < first - 1) {
        auto settled = base ? (base - 1) / NODO_VALIDATOR_EPOCH_BLOCKS : 0;
        while (++settled < (first - 1) / NODO_VALIDATOR_EPOCH_BLOCKS) {
            const auto next = settled * NODO_VALIDATOR_EPOCH_BLOCKS + 1;
            const auto block = blockchain.blockByHeight(next);
            const auto record = finality.findRecordForHeight(next);
            requireEpoch(block && record && record->matchesBlock(*block) &&
                             record->isStructurallyValid() && record->blockIndex() == next &&
                             (!verify || record->verify(history.setAt(next), verify->policy(),
                                                        verify->validatorSignatureProvider())),
                         "Missing finalized score history.");
            requireCompleteScores(*block, history);
            result.applyScores(*block);
        }
    }
    const auto start = std::max(base + 1, first);
    auto parent = blockchain.hashAtHeight(start - 1);
    for (auto cursor = start - 1; cursor < height; ++cursor) {
        const auto block = blockchain.blockByHeight(cursor + 1);
        const auto record = finality.findRecordForHeight(cursor + 1);
        requireEpoch(parent && block && block->index() == cursor + 1 && block->previousHash() == *parent &&
                         record && record->matchesBlock(*block) && record->isStructurallyValid(),
                     "Missing or inconsistent finalized epoch evidence.");
        requireCompleteScores(*block, history);
        const auto validators = history.setAt(cursor + 1);
        requireEpoch(!verify || record->verify(validators, verify->policy(),
                                               verify->validatorSignatureProvider()),
                     "Invalid persisted participation certificate.");
        result.collect(*block, validators, record->quorumCertificate());
        parent = block->hash();
    }
    return result;
}

std::string EpochCheckpoint::encode() const {
    const auto& entries = scores();
    requireEpoch(m_height && roundCount() == (m_height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS + 1 &&
                     entries.size() <= kMaxBytes / kScoreBytes,
                 "Invalid epoch checkpoint bounds.");
    std::size_t size = kHeaderBytes + entries.size() * kScoreBytes;
    visitRounds(0, [&](std::size_t, const Round& row) {
        size += kRoundBytes + row.bitmap.size();
        requireEpoch(size <= kMaxBytes, "Epoch checkpoint exceeds size limit.");
    });
    serialization::CanonicalWriter writer;
    writer.writeUInt8(kEpochVersion);
    writer.writeUInt64(m_height);
    writer.writeUInt32(static_cast<std::uint32_t>(entries.size()));
    for (const auto& [address, score] : entries) {
        serialization::writeAccount(writer, address);
        writer.writeUInt8(score.value);
        writer.writeUInt64(score.epoch);
    }
    writer.writeUInt32(static_cast<std::uint32_t>(roundCount()));
    visitRounds(0, [&](std::size_t, const Round& row) {
        writer.writeHash(row.hash);
        writer.writeUInt64(row.round);
        writer.writeBytes(row.bitmap);
    });
    return writer.byteString();
}

EpochCheckpoint EpochCheckpoint::decode(std::string_view bytes) {
    requireEpoch(bytes.size() <= kMaxBytes, "Epoch checkpoint exceeds size limit.");
    serialization::CanonicalReader reader(std::string(bytes),
                                           consensus::QuorumCertificate::kMaxSignerBitmapBytes);
    requireEpoch(reader.readUInt8() == kEpochVersion, "Unknown epoch checkpoint version.");
    EpochCheckpoint result;
    result.m_height = reader.readUInt64();
    const auto epoch = ValidatorLifecycle::epochIndexForBlock(result.m_height);
    const auto scoreCount = reader.readCount(kScoreBytes);
    requireEpoch((scoreCount == 0) == (epoch == 1), "Unexpected or missing settlement scores.");
    for (std::uint32_t i = 0; i < scoreCount; ++i) {
        auto address = serialization::readAccount(reader);
        const auto value = reader.readUInt8();
        const auto last = reader.readUInt64();
        requireEpoch(crypto::Address(address).isValid() &&
                         (result.m_scores.empty() || result.m_scores.rbegin()->first < address) &&
                         value <= economics::ValidatorScoreRecord::MAX_SCORE && last && last < epoch,
                     "Invalid or duplicate checkpoint score.");
        result.m_scores.insert_or_assign(address, Score{value, last});
    }
    const auto rows = reader.readCount(kRoundBytes + 1);
    requireEpoch(rows == (result.m_height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS + 1,
                 "Checkpoint does not cover the full epoch prefix.");
    std::set<crypto::Hash256> hashes;
    // The decoder owns each page exclusively until it is complete.
    std::shared_ptr<RoundPage> page;
    for (std::uint32_t i = 0; i < rows; ++i) {
        if (i % kRoundsPerPage == 0) {
            if (page) result.m_fullPages.push_back(std::move(page));
            page = std::make_shared<RoundPage>();
            page->reserve(std::min<std::size_t>(kRoundsPerPage, rows - i));
        }
        Round row{reader.readHash(), reader.readUInt64(), reader.readBytes()};
        requireEpoch(row.round && !row.hash.isZero() && !row.bitmap.empty() &&
                         hashes.insert(row.hash).second,
                     "Invalid or duplicate checkpoint participation row.");
        page->push_back(std::make_shared<const Round>(std::move(row)));
    }
    result.m_tail = std::move(page);
    reader.requireFullyConsumed();
    return result;
}

void EpochCheckpoint::verify(std::uint64_t expectedHeight, const crypto::Hash256& hash,
                             const core::ValidatorSetHistory& history,
                             const consensus::QuorumCertificate& qc) const {
    requireEpoch(expectedHeight && m_height == expectedHeight && blockHash() == hash &&
                     qc.blockIndex() == m_height && qc.blockHash() == hash &&
                     history.isLatestChangeValid(NODO_VALIDATOR_EPOCH_BLOCKS),
                 "Checkpoint participation belongs to another height or fork.");
    const auto first = m_height - (m_height - 1) % NODO_VALIDATOR_EPOCH_BLOCKS;
    const auto validators = history.setAt(first);
    const Electorate voters(validators);
    voters.checkCertificate(qc, validators);
    requireEpoch(matchesTip(expectedHeight, hash, qc),
                 "Checkpoint participation differs from the finality certificate.");
    std::uint64_t opportunities = 0;
    visitRounds(0, [&](std::size_t, const Round& row) {
        voters.checkBitmap(row.bitmap);
        opportunities = checkedAdd(opportunities, row.round, "Checkpoint round count");
    });
    requireEpoch(opportunities <= (std::numeric_limits<std::uint64_t>::max() - roundCount()) /
                                      voters.addresses.size(),
                 "Checkpoint participation target overflow.");

    // The committed score of an absent validator must survive a later
    // re-entry. Check the last eligible epoch for every key visible in the
    // retained window. Older entries are authenticated by the snapshot pin.
    std::map<std::string, std::uint64_t> latest;
    const auto oldest = history.firstRecordedHeight();
    for (auto end = first - 1; end >= oldest && end; end -= NODO_VALIDATOR_EPOCH_BLOCKS) {
        const auto settled = end / NODO_VALIDATOR_EPOCH_BLOCKS;
        for (const auto& address : history.setAt(end).eligibleValidatorAddresses()) {
            latest.try_emplace(address, settled);
        }
    }
    for (const auto& [key, last] : latest) {
        const auto found = scores().find(key);
        requireEpoch(found != scores().end() && found->second.epoch == last,
                     "Missing or stale validator score in checkpoint.");
    }
    for (const auto& [key, score] : scores()) {
        requireEpoch(score.epoch < ValidatorLifecycle::epochIndexForBlock(oldest) || latest.contains(key),
                     "Validator score does not match historical eligibility.");
    }
}

void EpochCheckpoint::verifyScoreOwners(const StakingRegistry& staking) const {
    if (scores().empty()) return;
    requireEpoch(staking.isBacked(), "Checkpoint scores require authenticated stake lots.");
    // Only the score keys predating the retained voting window need this
    // extra provenance check. Apply it uniformly, including retired keys.
    // One forward pass avoids chasing long rotation chains for every key.
    std::map<std::string, std::uint64_t> eligibleFrom;
    for (const auto& [id, lot] : staking.stakeLots()) {
        (void)id;
        if (lot.registration) {
            eligibleFrom.emplace(lot.originalValidatorAddress,
                                 lot.lockHeight ? ValidatorSetSchedule::activationEpoch(lot.lockHeight) : 1);
        }
    }
    for (const auto& event : staking.lifecycleRecords()) {
        if (event.action == StakeAction::VALIDATOR_KEY_ROTATE &&
            eligibleFrom.contains(event.previousValidatorAddress)) {
            eligibleFrom.emplace(event.validatorAddress,
                                 ValidatorSetSchedule::activationEpoch(event.blockHeight));
        }
    }
    for (const auto& [address, score] : scores()) {
        const auto found = eligibleFrom.find(address);
        requireEpoch(found != eligibleFrom.end() && found->second <= score.epoch,
                     "Validator score has no historical funded registration.");
    }
}

EpochParticipationSnapshot EpochCheckpoint::settlement(
    const std::string& chainId, const core::ValidatorSetHistory& history,
    std::int64_t settlementTimestamp
) const {
    requireEpoch(m_height && m_height % NODO_VALIDATOR_EPOCH_BLOCKS == 0,
                 "Cannot settle an incomplete epoch.");
    return participation(chainId, history, m_height - NODO_VALIDATOR_EPOCH_BLOCKS + 1,
                         settlementTimestamp);
}

EpochParticipationSnapshot EpochCheckpoint::participation(
    const std::string& chainId, const core::ValidatorSetHistory& history,
    std::uint64_t startBlock, std::int64_t settlementTimestamp
) const {
    const auto epoch = ValidatorLifecycle::epochIndexForBlock(m_height);
    const auto first = ValidatorLifecycle::epochStartBlock(epoch);
    requireEpoch(!chainId.empty() && settlementTimestamp > 0 &&
                     startBlock >= first && startBlock <= m_height &&
                     roundCount() == m_height - first + 1 &&
                     history.isLatestChangeValid(NODO_VALIDATOR_EPOCH_BLOCKS),
                 "Invalid epoch participation context.");
    const auto validators = history.setAt(startBlock);
    const Electorate voters(validators);
    const auto count = m_height - startBlock + 1;
    const auto begin = static_cast<std::size_t>(startBlock - first);
    std::uint64_t opportunities = 0;
    std::vector<std::size_t> proposers;
    proposers.reserve(static_cast<std::size_t>(count));
    visitRounds(begin, [&](std::size_t i, const Round& row) {
        voters.checkBitmap(row.bitmap);
        opportunities = checkedAdd(opportunities, row.round, "Epoch round opportunities");
        const auto proposer = consensus::ProposerSchedule::selectProposer(
            validators, chainId, first + i, row.round);
        const auto key = std::lower_bound(voters.addresses.begin(), voters.addresses.end(), proposer);
        requireEpoch(key != voters.addresses.end() && *key == proposer,
                     "Missing deterministic epoch proposer.");
        proposers.push_back(static_cast<std::size_t>(key - voters.addresses.begin()));
    });
    requireEpoch(opportunities <= (std::numeric_limits<std::uint64_t>::max() - count) /
                                      voters.addresses.size(),
                 "Epoch target work overflow.");
    const auto target = count + opportunities * voters.addresses.size();

    std::vector<economics::ValidationWorkRecord> workRecords;
    std::vector<economics::ValidatorScoreRecord> scoreRecords;
    scoreRecords.reserve(voters.addresses.size());
    for (std::size_t index = 0; index < voters.addresses.size(); ++index) {
        const auto& address = voters.addresses[index];
        // The original evidence hash commits the length and the exact
        // height/round/hash stream. Rebuild one validator at a time so
        // peak memory never includes a full transcript for every voter.
        serialization::CanonicalWriter voteEvidence;
        serialization::CanonicalWriter proposalEvidence;
        std::uint64_t votes = 0;
        std::uint64_t proposals = 0;
        visitRounds(begin, [&](std::size_t i, const Round& row) {
            const auto write = [&](serialization::CanonicalWriter& writer) {
                writer.writeUInt64(first + i);
                writer.writeUInt64(row.round);
                writer.writeHash(row.hash);
            };
            if (proposers[i - begin] == index) {
                ++proposals;
                write(proposalEvidence);
            }
            if (participated(row.bitmap, index)) {
                ++votes;
                write(voteEvidence);
            }
        });
        if (proposals) {
            workRecords.emplace_back(
                address, epoch, economics::ValidationWorkType::VALIDATE_BLOCK,
                economics::ValidationWorkResult::ACCEPTED, blockHash(),
                evidenceDigest("EPOCH/PROPOSALS", epoch, address, proposalEvidence),
                checkedWorkWeight(proposals), settlementTimestamp);
        }
        if (votes) {
            workRecords.emplace_back(
                address, epoch, economics::ValidationWorkType::CONSENSUS_VOTE,
                economics::ValidationWorkResult::ACCEPTED, blockHash(),
                evidenceDigest("EPOCH/VOTES", epoch, address, voteEvidence),
                checkedWorkWeight(votes), settlementTimestamp);
        }
        const auto prior = scores().find(address);
        const auto oldScore = prior == scores().end() ? 0 : prior->second.value;
        const auto newScore = static_cast<std::int32_t>(
            ProtectionRewards::epochParticipationPercent(votes, opportunities));
        serialization::CanonicalWriter uptime;
        uptime.writeUInt64(votes);
        uptime.writeUInt64(opportunities);
        scoreRecords.emplace_back(
            address, epoch, oldScore, newScore,
            newScore >= oldScore
                ? economics::ValidatorScoreReason::CONSISTENT_VALIDATION
                : economics::ValidatorScoreReason::MISSED_CHALLENGE,
            evidenceDigest("EPOCH/UPTIME", epoch, address, uptime),
            settlementTimestamp);
    }
    std::sort(workRecords.begin(), workRecords.end(), [](const auto& left, const auto& right) {
        if (left.validatorAddress() != right.validatorAddress()) {
            return left.validatorAddress() < right.validatorAddress();
        }
        return economics::validationWorkTypeToString(left.workType()) <
               economics::validationWorkTypeToString(right.workType());
    });
    EpochParticipationSnapshot snapshot(epoch, startBlock, m_height, target,
                                        std::move(workRecords), std::move(scoreRecords));
    requireEpoch(snapshot.isValid(), "Invalid finalized epoch participation.");
    return snapshot;
}

EpochParticipationSnapshot EpochParticipation::build(
    std::uint64_t epoch, std::uint64_t startBlock, std::uint64_t endBlock,
    const std::string& chainId, const core::Blockchain& blockchain,
    const core::ValidatorSetHistory& validatorSetHistory,
    const consensus::BlockFinalizationRegistry& finalizationRegistry,
    std::int64_t settlementTimestamp
) {
    requireEpoch(startBlock && startBlock <= endBlock &&
                     ValidatorLifecycle::epochIndexForBlock(startBlock) == epoch &&
                     ValidatorLifecycle::epochIndexForBlock(endBlock) == epoch,
                 "Invalid epoch participation interval.");
    return EpochCheckpoint::capture(chainId, blockchain, validatorSetHistory, finalizationRegistry, endBlock)
        .participation(chainId, validatorSetHistory, startBlock, settlementTimestamp);
}

} // namespace nodo::node
