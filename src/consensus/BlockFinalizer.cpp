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

    if (!m_quorumCertificate.isStructurallyValid()) {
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

BlockFinalizationRegistry::BlockFinalizationRegistry()
    : m_recordsByHeight() {}

bool BlockFinalizationRegistry::canRegister(
    const FinalizedBlockRecord& record
) const {
    if (!record.isStructurallyValid()) {
        return false;
    }

    const auto existing =
        m_recordsByHeight.find(record.blockIndex());

    if (existing == m_recordsByHeight.end()) {
        return true;
    }

    return existing->second.blockHash() == record.blockHash();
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

    const auto existing =
        m_recordsByHeight.find(record.blockIndex());

    if (existing != m_recordsByHeight.end()) {
        if (!existing->second.isStructurallyValid()) {
            return BlockFinalizationRegistryResult::rejected(
                BlockFinalizationRegistryStatus::INVALID_REGISTRY,
                "Existing finalized block record is invalid."
            );
        }

        if (existing->second.blockHash() == record.blockHash()) {
            return BlockFinalizationRegistryResult::duplicate(
                existing->second
            );
        }

        return BlockFinalizationRegistryResult::rejected(
            BlockFinalizationRegistryStatus::CONFLICTING_FINALIZATION,
            "A different block hash is already finalized at this height."
        );
    }

    m_recordsByHeight.emplace(
        record.blockIndex(),
        record
    );

    return BlockFinalizationRegistryResult::registered(record);
}

bool BlockFinalizationRegistry::hasFinalizedHeight(
    std::uint64_t blockIndex
) const {
    return m_recordsByHeight.find(blockIndex) != m_recordsByHeight.end();
}

bool BlockFinalizationRegistry::isFinalizedBlock(
    std::uint64_t blockIndex,
    const crypto::Hash256& blockHash
) const {
    const auto existing =
        m_recordsByHeight.find(blockIndex);

    if (existing == m_recordsByHeight.end()) {
        return false;
    }

    return existing->second.blockHash() == blockHash;
}

const FinalizedBlockRecord* BlockFinalizationRegistry::recordForHeight(
    std::uint64_t blockIndex
) const {
    const auto existing =
        m_recordsByHeight.find(blockIndex);

    if (existing == m_recordsByHeight.end()) {
        return nullptr;
    }

    return &existing->second;
}

std::uint64_t BlockFinalizationRegistry::highestFinalizedHeight() const {
    if (m_recordsByHeight.empty()) {
        return 0;
    }

    return m_recordsByHeight.rbegin()->first;
}

std::size_t BlockFinalizationRegistry::size() const {
    return m_recordsByHeight.size();
}

bool BlockFinalizationRegistry::isValid() const {
    for (const auto& [height, record] : m_recordsByHeight) {
        if (height == 0 ||
            record.blockIndex() != height ||
            !record.isStructurallyValid()) {
            return false;
        }
    }

    return true;
}

bool BlockFinalizationRegistry::isTipValid() const {
    if (m_recordsByHeight.empty()) {
        return true;
    }
    const auto tip = std::prev(m_recordsByHeight.end());
    return tip->first != 0 && tip->second.blockIndex() == tip->first &&
           tip->second.isStructurallyValid();
}

std::string BlockFinalizationRegistry::serialize() const {
    std::ostringstream oss;

    oss << "BlockFinalizationRegistry{"
        << "size=" << m_recordsByHeight.size()
        << ";highestFinalizedHeight=" << highestFinalizedHeight()
        << ";records=[";

    bool first = true;

    for (const auto& [_, record] : m_recordsByHeight) {
        if (!first) {
            oss << ",";
        }

        oss << record.blockHash().toHex();
        first = false;
    }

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

    if (!finalizationRegistry.isTipValid()) {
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

    blockchain.addBlock(block);

    const BlockFinalizationRegistryResult registration =
        finalizationRegistry.registerFinalizedBlock(record);

    if (registration.duplicate()) {
        return BlockFinalizationResult::duplicate(
            registration.record()
        );
    }

    if (!registration.registered()) {
        return BlockFinalizationResult::rejected(
            BlockFinalizationStatus::REGISTRATION_FAILED,
            registration.reason()
        );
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
