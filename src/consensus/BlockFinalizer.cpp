#include "utils/SafeScalar.hpp"
#include "consensus/BlockFinalizer.hpp"

#include "serialization/ObjectCodec.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::consensus {

FinalizedBlockRecord::FinalizedBlockRecord()
    : m_blockIndex(0),
      m_blockHash(),
      m_previousHash(),
      m_round(0),
      m_finalizedAt(0),
      m_quorumCertificate() {}

FinalizedBlockRecord::FinalizedBlockRecord(
    std::uint64_t blockIndex,
    crypto::Hash256 blockHash,
    crypto::Hash256 previousHash,
    std::uint64_t round,
    std::int64_t finalizedAt,
    QuorumCertificate quorumCertificate
)
    : m_blockIndex(blockIndex),
      m_blockHash(blockHash),
      m_previousHash(previousHash),
      m_round(round),
      m_finalizedAt(finalizedAt),
      m_quorumCertificate(std::move(quorumCertificate)) {}

std::uint64_t FinalizedBlockRecord::blockIndex() const {
    return m_blockIndex;
}

const crypto::Hash256& FinalizedBlockRecord::blockHash() const {
    return m_blockHash;
}

const crypto::Hash256& FinalizedBlockRecord::previousHash() const {
    return m_previousHash;
}

std::uint64_t FinalizedBlockRecord::round() const {
    return m_round;
}

std::int64_t FinalizedBlockRecord::finalizedAt() const {
    return m_finalizedAt;
}

const QuorumCertificate& FinalizedBlockRecord::quorumCertificate() const {
    return m_quorumCertificate;
}

bool FinalizedBlockRecord::matchesBlock(
    const core::Block& block
) const {
    return m_blockIndex == block.index() &&
           m_blockHash == block.hash() &&
           m_previousHash == block.previousHash() &&
           m_quorumCertificate.allVotesAtOrAfter(block.timestamp());
}

bool FinalizedBlockRecord::isStructurallyValid() const {
    if (m_blockIndex == 0 ||
        m_round == 0 ||
        m_finalizedAt <= 0) {
        return false;
    }

    if (m_blockHash.isZero() ||
        m_previousHash.isZero()) {
        return false;
    }

    if (m_quorumCertificate.decision() != ValidatorVoteDecision::PRECOMMIT ||
        !m_quorumCertificate.isStructurallyValid()) {
        return false;
    }

    if (m_quorumCertificate.blockIndex() != m_blockIndex ||
        m_quorumCertificate.blockHash() != m_blockHash ||
        m_quorumCertificate.previousHash() != m_previousHash ||
        m_quorumCertificate.round() != m_round) {
        return false;
    }

    return true;
}

bool FinalizedBlockRecord::verify(
    const core::ValidatorRegistry& validatorRegistry,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider, VoteProfile profile
) const {
    if (!isStructurallyValid()) {
        return false;
    }

    return m_quorumCertificate.verify(
        validatorRegistry,
        policy,
        provider,
        ValidatorVoteDecision::PRECOMMIT, profile
    );
}

std::string FinalizedBlockRecord::encode() const {
    serialization::CanonicalWriter writer = serialization::beginObject(
        serialization::ObjectKind::FINALIZED_RECORD);
    // The certificate already carries height, round and both block IDs.
    writer.writeInt64(m_finalizedAt);
    writer.writeString(m_quorumCertificate.encode());
    return writer.byteString();
}

FinalizedBlockRecord FinalizedBlockRecord::decode(std::string_view bytes) {
    serialization::CanonicalReader reader = serialization::openObject(
        serialization::ObjectKind::FINALIZED_RECORD,
        bytes,
        3U * 1024U * 1024U
    );
    const std::int64_t finalizedAt = reader.readInt64();
    QuorumCertificate certificate =
        QuorumCertificate::decode(reader.readString());
    reader.requireFullyConsumed();

    const std::uint64_t blockIndex = certificate.blockIndex();
    const crypto::Hash256 blockHash = certificate.blockHash();
    const crypto::Hash256 previousHash = certificate.previousHash();
    const std::uint64_t round = certificate.round();
    FinalizedBlockRecord record(
        blockIndex, blockHash, previousHash, round, finalizedAt,
        std::move(certificate)
    );
    if (!record.isStructurallyValid()) {
        throw std::invalid_argument(
            "Encoded FinalizedBlockRecord is structurally invalid.");
    }
    return record;
}

std::string blockFinalizationRegistryStatusToString(
    BlockFinalizationRegistryStatus status
) {
    switch (status) {
        case BlockFinalizationRegistryStatus::REGISTERED:
            return "REGISTERED";
        case BlockFinalizationRegistryStatus::DUPLICATE:
            return "DUPLICATE";
        case BlockFinalizationRegistryStatus::CONFLICTING_FINALIZATION:
            return "CONFLICTING_FINALIZATION";
        case BlockFinalizationRegistryStatus::INVALID_RECORD:
            return "INVALID_RECORD";
        case BlockFinalizationRegistryStatus::INVALID_REGISTRY:
            return "INVALID_REGISTRY";
        default:
            return "INVALID_REGISTRY";
    }
}

BlockFinalizationRegistryResult::BlockFinalizationRegistryResult()
    : m_status(BlockFinalizationRegistryStatus::INVALID_REGISTRY),
      m_reason("Uninitialized block finalization registry result."),
      m_record() {}

BlockFinalizationRegistryResult BlockFinalizationRegistryResult::registered(
    FinalizedBlockRecord record
) {
    BlockFinalizationRegistryResult result;
    result.m_status = BlockFinalizationRegistryStatus::REGISTERED;
    result.m_reason = "";
    result.m_record = std::move(record);
    return result;
}

BlockFinalizationRegistryResult BlockFinalizationRegistryResult::duplicate(
    FinalizedBlockRecord record
) {
    BlockFinalizationRegistryResult result;
    result.m_status = BlockFinalizationRegistryStatus::DUPLICATE;
    result.m_reason = "Finalized block already registered.";
    result.m_record = std::move(record);
    return result;
}

BlockFinalizationRegistryResult BlockFinalizationRegistryResult::rejected(
    BlockFinalizationRegistryStatus status,
    std::string reason
) {
    BlockFinalizationRegistryResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

BlockFinalizationRegistryStatus BlockFinalizationRegistryResult::status() const {
    return m_status;
}

const std::string& BlockFinalizationRegistryResult::reason() const {
    return m_reason;
}

const FinalizedBlockRecord& BlockFinalizationRegistryResult::record() const {
    return m_record;
}

bool BlockFinalizationRegistryResult::registered() const {
    return m_status == BlockFinalizationRegistryStatus::REGISTERED;
}

bool BlockFinalizationRegistryResult::duplicate() const {
    return m_status == BlockFinalizationRegistryStatus::DUPLICATE;
}

bool BlockFinalizationRegistryResult::success() const {
    return registered() || duplicate();
}

std::string BlockFinalizationRegistryResult::serialize() const {
    std::ostringstream oss;

    oss << "BlockFinalizationRegistryResult{"
        << "status=" << blockFinalizationRegistryStatusToString(m_status)
        << ";reason=" << m_reason
        << ";record="
        << (m_record.isStructurallyValid() ? m_record.blockHash().toHex() : "NONE")
        << "}";

    return oss.str();
}

namespace {

// The first retained certificate must name the authenticated parent. Every
// retained vote must be later than that parent's timestamp. The verifier
// reserves one successor height and timestamp when accepting a checkpoint.
bool followsCheckpoint(const FinalizedBlockRecord& record,
                       const core::AuthenticatedCheckpointHeader& header) {
    return record.blockIndex() > header.height() &&
           (record.blockIndex() != header.height() + 1 ||
            record.previousHash() == header.hash()) &&
           record.quorumCertificate().allVotesAtOrAfter(header.timestamp() + 1);
}

} // namespace

BlockFinalizationRegistry::BlockFinalizationRegistry()
    : m_recordsByHeight() {}

void BlockFinalizationRegistry::resetFromCheckpoint(
    const core::AuthenticatedCheckpointHeader& checkpoint) {
    auto base = std::make_shared<const core::AuthenticatedCheckpointHeader>(checkpoint);
    *this = BlockFinalizationRegistry{};
    m_highestHeight = base->height();
    m_checkpoint = std::move(base);
}

std::uint64_t BlockFinalizationRegistry::baseHeight() const {
    return m_checkpoint ? m_checkpoint->height() : 0;
}

bool BlockFinalizationRegistry::matchesBase(const core::Blockchain& chain) const {
    const auto* header = chain.checkpointHeader();
    if (!header) {
        return !m_checkpoint;
    }
    if (!m_checkpoint) {
        return false;
    }
    // The pin deliberately excludes the QC. Within a local runtime the exact
    // proof also matters: its vote timestamps determine the next BFT time.
    return header->replayBase() == m_checkpoint->replayBase() ||
           (header->checkpointId() == m_checkpoint->checkpointId() &&
            header->quorumCertificate().encode() == m_checkpoint->quorumCertificate().encode());
}

void BlockFinalizationRegistry::attachBackingStore(
    std::shared_ptr<FinalizationBackingStore> backingStore,
    std::size_t maxCachedRecords) {
    if (!backingStore) {
        return;
    }
    if (m_backingStore && m_backingStore != backingStore) {
        throw std::invalid_argument("Rebuild finality history before changing stores.");
    }
    // Replay may start at the checkpoint with an already durable suffix.
    // Authenticate its parent even when the cursor hides every stored QC.
    if (!m_backingStore && m_checkpoint && backingStore->storedFinalizationRecordCount()) {
        const auto first = baseHeight() + 1;
        const auto record = backingStore->loadFinalizationRecord(first);
        const auto staged = m_recordsByHeight.get(first);
        if (backingStore->lowestStoredFinalizationHeight() != first ||
            !record || !record->isStructurallyValid() || record->blockIndex() != first ||
            !followsCheckpoint(*record, *m_checkpoint) ||
            (staged && staged->encode() != record->encode())) {
            throw std::invalid_argument("Stored finality does not extend the checkpoint.");
        }
    }
    m_recordCache = std::make_shared<utils::BoundedLruCache<
        std::uint64_t, std::shared_ptr<const FinalizedBlockRecord>>>(maxCachedRecords);
    m_backingStore = std::move(backingStore);
}

std::optional<BlockFinalizationRegistry>
BlockFinalizationRegistry::openFromBackingStore(
    std::shared_ptr<FinalizationBackingStore> backingStore,
    std::uint64_t tipHeight, std::size_t maxCachedRecords,
    const core::AuthenticatedCheckpointHeader* checkpoint) {
    const auto baseHeight = checkpoint ? checkpoint->height() : 0;
    if (!backingStore || tipHeight < baseHeight) {
        return std::nullopt;
    }
    BlockFinalizationRegistry registry;
    if (checkpoint) {
        registry.resetFromCheckpoint(*checkpoint);
    }
    const auto count = backingStore->storedFinalizationRecordCount();
    const auto lowest = backingStore->lowestStoredFinalizationHeight();
    const auto highest = backingStore->highestStoredFinalizationHeight();
    if (count < tipHeight - baseHeight ||
        (lowest && (*lowest <= baseHeight || *lowest - baseHeight != 1)) ||
        (count && (highest <= baseHeight || highest - baseHeight != count)) ||
        (!count && (lowest || highest))) {
        return std::nullopt;
    }
    try {
        registry.attachBackingStore(backingStore, maxCachedRecords);
    } catch (const std::invalid_argument&) {
        return std::nullopt;
    }
    if (tipHeight == baseHeight) {
        return registry;
    }
    const auto tipRecord = backingStore->loadFinalizationRecord(tipHeight);
    if (!tipRecord.has_value() || !tipRecord->isStructurallyValid() ||
        tipRecord->blockIndex() != tipHeight ||
        (checkpoint && !followsCheckpoint(*tipRecord, *checkpoint))) {
        return std::nullopt;
    }
    registry.m_firstHeight = baseHeight + 1;
    if (!checkpoint && registry.m_firstHeight != tipHeight &&
        !backingStore->hasFinalizationRecord(registry.m_firstHeight)) {
        return std::nullopt;
    }
    registry.m_highestHeight = tipHeight;
    registry.m_persistedHeight = tipHeight;
    registry.m_recordCount = tipHeight - baseHeight;
    registry.m_latestRecord =
        std::make_shared<const FinalizedBlockRecord>(*tipRecord);
    if (maxCachedRecords > 0) {
        registry.m_recordCache->put(tipHeight, registry.m_latestRecord);
    }
    return registry;
}

void BlockFinalizationRegistry::flushToBackingStore() {
    if (!m_backingStore || m_recordsByHeight.empty()) {
        return;
    }
    constexpr std::size_t batchSize = 32;
    std::vector<FinalizedBlockRecord> batch;
    for (const auto& [height, record] : m_recordsByHeight) {
        (void)height;
        batch.push_back(record);
        if (batch.size() == batchSize) {
            m_backingStore->putFinalizationRecords(batch);
            batch.clear();
        }
    }
    if (!batch.empty()) {
        m_backingStore->putFinalizationRecords(batch);
    }
    m_persistedHeight = m_highestHeight;
    m_recordsByHeight.clear();
}

bool BlockFinalizationRegistry::isDiskBacked() const {
    return m_backingStore != nullptr;
}

std::size_t BlockFinalizationRegistry::cachedRecordCount() const {
    return m_recordCache ? m_recordCache->size() : 0;
}

std::size_t BlockFinalizationRegistry::maxCachedRecords() const {
    return m_recordCache ? m_recordCache->capacity() : 0;
}

std::size_t BlockFinalizationRegistry::uncommittedRecordCount() const {
    return m_recordsByHeight.size();
}

std::size_t BlockFinalizationRegistry::inMemoryRecordCount() const {
    if (!m_backingStore) {
        return m_recordsByHeight.size();
    }
    return cachedRecordCount() + m_recordsByHeight.size();
}

bool BlockFinalizationRegistry::acceptsNewRecord(const FinalizedBlockRecord& record) const {
    if (record.blockIndex() <= m_persistedHeight) {
        return false;
    }
    // A standalone registry may collect sparse historical proofs. Every
    // checkpoint successor must extend the authenticated finality chain.
    if (!m_checkpoint) {
        return true;
    }
    return record.blockIndex() > m_highestHeight &&
           record.blockIndex() - m_highestHeight == 1 &&
           followsCheckpoint(record, *m_checkpoint) &&
           (!m_latestRecord || record.previousHash() == m_latestRecord->blockHash());
}

bool BlockFinalizationRegistry::canRegister(
    const FinalizedBlockRecord& record
) const {
    if (!record.isStructurallyValid()) {
        return false;
    }

    const std::optional<FinalizedBlockRecord> existing =
        findRecordForHeight(record.blockIndex());

    if (!existing.has_value()) {
        return acceptsNewRecord(record);
    }

    return existing->blockHash() == record.blockHash();
}

BlockFinalizationRegistryResult BlockFinalizationRegistry::registerFinalizedBlock(
    const FinalizedBlockRecord& record
) {
    if (!record.isStructurallyValid()) {
        return BlockFinalizationRegistryResult::rejected(
            BlockFinalizationRegistryStatus::INVALID_RECORD,
            "Finalized block record is structurally invalid."
        );
    }

    const std::optional<FinalizedBlockRecord> existing =
        findRecordForHeight(record.blockIndex());

    if (existing.has_value()) {
        if (!existing->isStructurallyValid()) {
            return BlockFinalizationRegistryResult::rejected(
                BlockFinalizationRegistryStatus::INVALID_REGISTRY,
                "Existing finalized block record is invalid."
            );
        }

        if (existing->blockHash() == record.blockHash()) {
            return BlockFinalizationRegistryResult::duplicate(
                *existing
            );
        }

        return BlockFinalizationRegistryResult::rejected(
            BlockFinalizationRegistryStatus::CONFLICTING_FINALIZATION,
            "A different block hash is already finalized at this height."
        );
    }

    if (!acceptsNewRecord(record)) {
        return BlockFinalizationRegistryResult::rejected(
            BlockFinalizationRegistryStatus::INVALID_REGISTRY,
            "Record does not extend the retained finality history."
        );
    }
    const auto latest = record.blockIndex() > m_highestHeight
        ? std::make_shared<const FinalizedBlockRecord>(record) : m_latestRecord;
    m_recordsByHeight.emplace(record.blockIndex(), record);
    ++m_recordCount;
    if (m_firstHeight == 0 || record.blockIndex() < m_firstHeight) {
        m_firstHeight = record.blockIndex();
    }
    m_highestHeight = std::max(m_highestHeight, record.blockIndex());
    m_latestRecord = latest;

    return BlockFinalizationRegistryResult::registered(record);
}

bool BlockFinalizationRegistry::hasFinalizedHeight(
    std::uint64_t blockIndex
) const {
    return (m_checkpoint && blockIndex == baseHeight()) ||
           findRecordForHeight(blockIndex).has_value();
}

bool BlockFinalizationRegistry::isFinalizedBlock(
    std::uint64_t blockIndex,
    const crypto::Hash256& blockHash
) const {
    if (m_checkpoint && blockIndex == baseHeight()) {
        return m_checkpoint->hash() == blockHash;
    }
    if (m_latestRecord && m_latestRecord->blockIndex() == blockIndex) {
        return m_latestRecord->blockHash() == blockHash;
    }
    const std::optional<FinalizedBlockRecord> existing =
        findRecordForHeight(blockIndex);

    if (!existing.has_value()) {
        return false;
    }

    return existing->blockHash() == blockHash;
}

std::optional<FinalizedBlockRecord>
BlockFinalizationRegistry::findRecordForHeight(
    std::uint64_t blockIndex
) const {
    if (m_recordCount == 0 || blockIndex < m_firstHeight || blockIndex > m_highestHeight) {
        return std::nullopt;
    }
    if (m_latestRecord && m_latestRecord->blockIndex() == blockIndex) {
        return *m_latestRecord;
    }
    if (const FinalizedBlockRecord* staged = m_recordsByHeight.get(blockIndex)) {
        return *staged;
    }
    if (!m_backingStore || blockIndex > m_persistedHeight) {
        return std::nullopt;
    }
    if (m_recordCache) {
        if (const auto cached = m_recordCache->get(blockIndex);
            cached.has_value() && *cached) {
            return **cached;
        }
    }
    const auto loaded = m_backingStore->loadFinalizationRecord(blockIndex);
    if (!loaded) {
        if (m_recordCount == m_highestHeight - m_firstHeight + 1) {
            throw std::runtime_error("Missing persisted finalization record.");
        }
        return std::nullopt;
    }
    if (loaded->blockIndex() != blockIndex || !loaded->isStructurallyValid() ||
        (m_checkpoint && !followsCheckpoint(*loaded, *m_checkpoint))) {
        throw std::runtime_error("Invalid persisted finalization record.");
    }
    if (m_recordCache && m_recordCache->capacity()) {
        m_recordCache->put(blockIndex, std::make_shared<const FinalizedBlockRecord>(*loaded));
    }
    return loaded;
}

const FinalizedBlockRecord* BlockFinalizationRegistry::recordForHeight(
    std::uint64_t blockIndex
) const {
    auto record = findRecordForHeight(blockIndex);
    m_pinnedLastRecord = record
        ? std::make_shared<const FinalizedBlockRecord>(std::move(*record)) : nullptr;
    return m_pinnedLastRecord.get();
}

std::uint64_t BlockFinalizationRegistry::highestFinalizedHeight() const {
    return m_highestHeight;
}

std::size_t BlockFinalizationRegistry::size() const {
    return static_cast<std::size_t>(m_recordCount);
}

void BlockFinalizationRegistry::visitRecords(
    const std::function<void(const FinalizedBlockRecord&)>& visitor
) const {
    std::uint64_t count = 0;
    auto previousHash = m_checkpoint ? m_checkpoint->hash() : crypto::Hash256{};
    auto inspect = [&](std::uint64_t height, const FinalizedBlockRecord& record) {
        if (height == 0 || record.blockIndex() != height ||
            !record.isStructurallyValid() ||
            (count == 0 && height != m_firstHeight) ||
            (m_checkpoint && (height != m_firstHeight + count ||
                              record.previousHash() != previousHash ||
                              !followsCheckpoint(record, *m_checkpoint))) ||
            (height == m_highestHeight &&
             (!m_latestRecord || m_latestRecord->encode() != record.encode()))) {
            throw std::runtime_error("Inconsistent finalized block history.");
        }
        previousHash = record.blockHash();
        ++count;
        visitor(record);
    };

    // Audit the actual persisted prefix, even if the tip or LRU is warm.
    // A separate overlay may extend a shared store past this version's tip.
    if (m_persistedHeight) {
        for (auto height = m_firstHeight; ; ++height) {
            if (const auto record = m_backingStore->loadFinalizationRecord(height)) {
                inspect(height, *record);
            }
            if (height == m_persistedHeight) {
                break;
            }
        }
    }
    for (const auto& [height, record] : m_recordsByHeight) {
        inspect(height, record);
    }
    if (count != m_recordCount) {
        throw std::runtime_error("Incomplete finalized block history.");
    }
}

bool BlockFinalizationRegistry::isValid() const {
    if (m_recordCount == 0) {
        return isTipValid() && m_firstHeight == 0 && m_recordsByHeight.empty();
    }
    if (m_firstHeight == 0 || m_firstHeight > m_highestHeight ||
        m_persistedHeight > m_highestHeight || !isTipValid()) {
        return false;
    }
    try {
        visitRecords([](const FinalizedBlockRecord&) {});
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool BlockFinalizationRegistry::isTipValid() const {
    if (m_recordCount == 0) {
        return m_highestHeight == baseHeight() && !m_latestRecord;
    }
    if (!m_latestRecord || m_firstHeight <= baseHeight() ||
        (baseHeight() && (m_firstHeight - baseHeight() != 1 ||
                          m_highestHeight - baseHeight() != m_recordCount))) {
        return false;
    }
    return m_highestHeight != 0 &&
           m_latestRecord->blockIndex() == m_highestHeight &&
           m_latestRecord->isStructurallyValid();
}

std::string BlockFinalizationRegistry::serialize() const {
    std::ostringstream oss;

    oss << "BlockFinalizationRegistry{"
        << "size=" << m_recordCount
        << ";highestFinalizedHeight=" << highestFinalizedHeight()
        << ";records=[";

    bool first = true;
    visitRecords([&](const FinalizedBlockRecord& record) {
        if (!first) {
            oss << ",";
        }
        oss << record.blockHash().toHex();
        first = false;
    });

    oss << "]}";

    return oss.str();
}

std::string blockFinalizationStatusToString(
    BlockFinalizationStatus status
) {
    switch (status) {
        case BlockFinalizationStatus::FINALIZED:
            return "FINALIZED";
        case BlockFinalizationStatus::DUPLICATE_FINALIZATION:
            return "DUPLICATE_FINALIZATION";
        case BlockFinalizationStatus::INVALID_BLOCKCHAIN:
            return "INVALID_BLOCKCHAIN";
        case BlockFinalizationStatus::INVALID_BLOCK:
            return "INVALID_BLOCK";
        case BlockFinalizationStatus::INVALID_CERTIFICATE:
            return "INVALID_CERTIFICATE";
        case BlockFinalizationStatus::CERTIFICATE_BLOCK_MISMATCH:
            return "CERTIFICATE_BLOCK_MISMATCH";
        case BlockFinalizationStatus::INVALID_FINALIZATION_REGISTRY:
            return "INVALID_FINALIZATION_REGISTRY";
        case BlockFinalizationStatus::ALREADY_FINALIZED_CONFLICT:
            return "ALREADY_FINALIZED_CONFLICT";
        case BlockFinalizationStatus::APPEND_REJECTED:
            return "APPEND_REJECTED";
        case BlockFinalizationStatus::REGISTRATION_FAILED:
            return "REGISTRATION_FAILED";
        default:
            return "INVALID_BLOCK";
    }
}

BlockFinalizationResult::BlockFinalizationResult()
    : m_status(BlockFinalizationStatus::INVALID_BLOCK),
      m_reason("Uninitialized block finalization result."),
      m_record() {}

BlockFinalizationResult BlockFinalizationResult::finalized(
    FinalizedBlockRecord record
) {
    BlockFinalizationResult result;
    result.m_status = BlockFinalizationStatus::FINALIZED;
    result.m_reason = "";
    result.m_record = std::move(record);
    return result;
}

BlockFinalizationResult BlockFinalizationResult::duplicate(
    FinalizedBlockRecord record
) {
    BlockFinalizationResult result;
    result.m_status = BlockFinalizationStatus::DUPLICATE_FINALIZATION;
    result.m_reason = "Block already finalized.";
    result.m_record = std::move(record);
    return result;
}

BlockFinalizationResult BlockFinalizationResult::rejected(
    BlockFinalizationStatus status,
    std::string reason
) {
    BlockFinalizationResult result;
    result.m_status = status;
    result.m_reason = std::move(reason);
    return result;
}

BlockFinalizationStatus BlockFinalizationResult::status() const {
    return m_status;
}

const std::string& BlockFinalizationResult::reason() const {
    return m_reason;
}

const FinalizedBlockRecord& BlockFinalizationResult::record() const {
    return m_record;
}

bool BlockFinalizationResult::finalized() const {
    return m_status == BlockFinalizationStatus::FINALIZED;
}

bool BlockFinalizationResult::duplicate() const {
    return m_status == BlockFinalizationStatus::DUPLICATE_FINALIZATION;
}

bool BlockFinalizationResult::success() const {
    return finalized() || duplicate();
}

std::string BlockFinalizationResult::serialize() const {
    std::ostringstream oss;

    oss << "BlockFinalizationResult{"
        << "status=" << blockFinalizationStatusToString(m_status)
        << ";reason=" << m_reason
        << ";record="
        << (m_record.isStructurallyValid() ? m_record.blockHash().toHex() : "NONE")
        << "}";

    return oss.str();
}

BlockFinalizationResult BlockFinalizer::finalizeBlock(
    core::Blockchain& blockchain,
    const core::Block& block,
    const QuorumCertificate& certificate,
    const core::ValidatorRegistry& validatorRegistry,
    BlockFinalizationRegistry& finalizationRegistry,
    const crypto::CryptoPolicy& policy,
    const crypto::SignatureProvider& provider,
    std::int64_t finalizedAt, VoteProfile profile
) {
    if (blockchain.empty() || !blockchain.isTipValid()) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_BLOCKCHAIN,
            "Blockchain is empty or invalid."
        );
    }

    if (!finalizationRegistry.isTipValid() ||
        !finalizationRegistry.matchesBase(blockchain)) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_FINALIZATION_REGISTRY,
            "Block finalization registry is invalid."
        );
    }

    if (!block.isValid(false) || block.isGenesisBlock()) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_BLOCK,
            "Only valid non-genesis blocks can be finalized."
        );
    }

    if (finalizedAt <= 0) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_BLOCK,
            "Finalization timestamp must be positive."
        );
    }

    if (!blockchain.canAppendBlock(block)) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::APPEND_REJECTED,
            "Block cannot be appended to current blockchain tip."
        );
    }

    if (blockchain.tipHeight() > 0 &&
        !finalizationRegistry.isFinalizedBlock(
            blockchain.tipHeight(), blockchain.tipHash())) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_FINALIZATION_REGISTRY,
            "Missing finalization for the current parent block."
        );
    }

    if (!certificate.verify(
            validatorRegistry,
            policy,
            provider,
            ValidatorVoteDecision::PRECOMMIT, profile
        )) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_CERTIFICATE,
            "Quorum certificate failed verification."
        );
    }

    if (!certificateMatchesBlock(
            block,
            certificate
        )) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::CERTIFICATE_BLOCK_MISMATCH,
            "Quorum certificate does not match block."
        );
    }

    FinalizedBlockRecord record(
        block.index(),
        block.hash(),
        block.previousHash(),
        certificate.round(),
        finalizedAt,
        certificate
    );

    if (!record.matchesBlock(block)) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_CERTIFICATE,
            "PRECOMMIT vote time is earlier than the certified block time."
        );
    }

    if (!record.verify(
            validatorRegistry,
            policy,
            provider, profile
        )) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::INVALID_CERTIFICATE,
            "Finalized block record failed verification."
        );
    }

    if (!finalizationRegistry.canRegister(record)) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::ALREADY_FINALIZED_CONFLICT,
            "A conflicting block is already finalized at this height."
        );
    }

    // Stage the proof before publishing either half of a finalization.
    auto staged = finalizationRegistry;
    const BlockFinalizationRegistryResult registration =
        staged.registerFinalizedBlock(record);
    if (!registration.success()) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::REGISTRATION_FAILED,
            registration.reason()
        );
    }

    blockchain.addBlock(block);
    finalizationRegistry = std::move(staged);
    if (registration.duplicate()) {
        return BlockFinalizationResult::duplicate(registration.record());
    }

    return BlockFinalizationResult::finalized(
        registration.record()
    );
}

bool BlockFinalizer::certificateMatchesBlock(
    const core::Block& block,
    const QuorumCertificate& certificate
) {
    return certificate.blockIndex() == block.index() &&
           certificate.blockHash() == block.hash() &&
           certificate.previousHash() == block.previousHash();
}

} // namespace nodo::consensus
