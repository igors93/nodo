#include "utils/SafeScalar.hpp"
#include "consensus/ForkChoice.hpp"
#include "serialization/ObjectCodec.hpp"

#include <sstream>
#include <utility>

namespace nodo::consensus {

namespace {

FinalizedCheckpoint checkpointFromRecord(
    const FinalizedBlockRecord& record
) {
    return FinalizedCheckpoint(
        record.blockIndex(),
        record.blockHash(),
        record.previousHash(),
        record.round(),
        record.finalizedAt()
    );
}

} // namespace

FinalizedCheckpoint::FinalizedCheckpoint()
    : m_blockIndex(0),
      m_blockHash(),
      m_previousHash(),
      m_round(0),
      m_finalizedAt(0) {}

FinalizedCheckpoint::FinalizedCheckpoint(
    std::uint64_t blockIndex,
    crypto::Hash256 blockHash,
    crypto::Hash256 previousHash,
    std::uint64_t round,
    std::int64_t finalizedAt
)
    : m_blockIndex(blockIndex),
      m_blockHash(blockHash),
      m_previousHash(previousHash),
      m_round(round),
      m_finalizedAt(finalizedAt) {}

std::uint64_t FinalizedCheckpoint::blockIndex() const {
    return m_blockIndex;
}

const crypto::Hash256& FinalizedCheckpoint::blockHash() const {
    return m_blockHash;
}

const crypto::Hash256& FinalizedCheckpoint::previousHash() const {
    return m_previousHash;
}

std::uint64_t FinalizedCheckpoint::round() const {
    return m_round;
}

std::int64_t FinalizedCheckpoint::finalizedAt() const {
    return m_finalizedAt;
}

bool FinalizedCheckpoint::isValid() const {
    return m_blockIndex > 0 &&
           m_round > 0 &&
           m_finalizedAt > 0 &&
           !m_blockHash.isZero() &&
           !m_previousHash.isZero();
}

std::string FinalizedCheckpoint::serialize() const {
    std::ostringstream oss;

    oss << "FinalizedCheckpoint{"
        << "blockIndex=" << m_blockIndex
        << ";blockHash=" << m_blockHash.toHex()
        << ";previousHash=" << m_previousHash.toHex()
        << ";round=" << m_round
        << ";finalizedAt=" << m_finalizedAt
        << "}";

    return oss.str();
}

ChainForkSummary::ChainForkSummary()
    : m_chainSize(0),
      m_latestBlockIndex(0),
      m_latestBlockHash(),
      m_hasFinalizedCheckpoint(false),
      m_finalizedCheckpoint() {}

ChainForkSummary::ChainForkSummary(
    std::size_t chainSize,
    std::uint64_t latestBlockIndex,
    crypto::Hash256 latestBlockHash
)
    : m_chainSize(chainSize),
      m_latestBlockIndex(latestBlockIndex),
      m_latestBlockHash(latestBlockHash),
      m_hasFinalizedCheckpoint(false),
      m_finalizedCheckpoint() {}

ChainForkSummary::ChainForkSummary(
    std::size_t chainSize,
    std::uint64_t latestBlockIndex,
    crypto::Hash256 latestBlockHash,
    FinalizedCheckpoint finalizedCheckpoint
)
    : m_chainSize(chainSize),
      m_latestBlockIndex(latestBlockIndex),
      m_latestBlockHash(latestBlockHash),
      m_hasFinalizedCheckpoint(true),
      m_finalizedCheckpoint(std::move(finalizedCheckpoint)) {}

std::size_t ChainForkSummary::chainSize() const {
    return m_chainSize;
}

std::uint64_t ChainForkSummary::baseHeight() const {
    return m_baseHeight;
}

const crypto::Hash256& ChainForkSummary::baseHash() const {
    return m_baseHash;
}

std::uint64_t ChainForkSummary::finalizedHeight() const {
    return m_hasFinalizedCheckpoint ? m_finalizedCheckpoint.blockIndex() : m_baseHeight;
}

const crypto::Hash256& ChainForkSummary::finalizedHash() const {
    return m_hasFinalizedCheckpoint ? m_finalizedCheckpoint.blockHash() : m_baseHash;
}

std::uint64_t ChainForkSummary::latestBlockIndex() const {
    return m_latestBlockIndex;
}

const crypto::Hash256& ChainForkSummary::latestBlockHash() const {
    return m_latestBlockHash;
}

bool ChainForkSummary::hasFinalizedCheckpoint() const {
    return m_hasFinalizedCheckpoint;
}

const FinalizedCheckpoint& ChainForkSummary::finalizedCheckpoint() const {
    return m_finalizedCheckpoint;
}

bool ChainForkSummary::isValid() const {
    // Genesis is retained as a body. A checkpoint contributes only its
    // authenticated identity, so a chain at the boundary has zero bodies.
    const std::size_t genesisBodies = m_baseHeight == 0 ? 1 : 0;
    if (m_chainSize < genesisBodies ||
        m_latestBlockHash.isZero() ||
        m_latestBlockIndex < m_baseHeight ||
        m_latestBlockIndex - m_baseHeight != m_chainSize - genesisBodies ||
        (m_baseHeight > 0 && (m_baseHash.isZero() ||
         (m_latestBlockIndex == m_baseHeight && m_latestBlockHash != m_baseHash)))) {
        return false;
    }

    if (!m_hasFinalizedCheckpoint) {
        return true;
    }

    return m_finalizedCheckpoint.isValid() &&
           finalizedHeight() > m_baseHeight &&
           finalizedHeight() <= m_latestBlockIndex &&
           (finalizedHeight() != m_latestBlockIndex || finalizedHash() == m_latestBlockHash);
}

std::string ChainForkSummary::serialize() const {
    std::ostringstream oss;

    oss << "ChainForkSummary{"
        << "chainSize=" << m_chainSize
        << ";baseHeight=" << m_baseHeight
        << ";baseHash=" << m_baseHash.toHex()
        << ";latestBlockIndex=" << m_latestBlockIndex
        << ";latestBlockHash=" << m_latestBlockHash.toHex()
        << ";hasFinalizedCheckpoint=" << (m_hasFinalizedCheckpoint ? "true" : "false")
        << ";finalizedCheckpoint="
        << (m_hasFinalizedCheckpoint ? m_finalizedCheckpoint.serialize() : "NONE")
        << "}";

    return oss.str();
}

std::string forkChoiceDecisionToString(
    ForkChoiceDecision decision
) {
    switch (decision) {
        case ForkChoiceDecision::KEEP_LOCAL:
            return "KEEP_LOCAL";
        case ForkChoiceDecision::ADOPT_CANDIDATE:
            return "ADOPT_CANDIDATE";
        case ForkChoiceDecision::EQUAL_CHAINS:
            return "EQUAL_CHAINS";
        case ForkChoiceDecision::REJECT_CANDIDATE:
            return "REJECT_CANDIDATE";
        default:
            return "REJECT_CANDIDATE";
    }
}

std::string forkChoiceRejectReasonToString(
    ForkChoiceRejectReason reason
) {
    switch (reason) {
        case ForkChoiceRejectReason::NONE:
            return "NONE";
        case ForkChoiceRejectReason::INVALID_LOCAL_CHAIN:
            return "INVALID_LOCAL_CHAIN";
        case ForkChoiceRejectReason::INVALID_CANDIDATE_CHAIN:
            return "INVALID_CANDIDATE_CHAIN";
        case ForkChoiceRejectReason::INVALID_LOCAL_FINALIZATION_REGISTRY:
            return "INVALID_LOCAL_FINALIZATION_REGISTRY";
        case ForkChoiceRejectReason::INVALID_CANDIDATE_FINALIZATION_REGISTRY:
            return "INVALID_CANDIDATE_FINALIZATION_REGISTRY";
        case ForkChoiceRejectReason::CANDIDATE_CONFLICTS_WITH_LOCAL_FINALITY:
            return "CANDIDATE_CONFLICTS_WITH_LOCAL_FINALITY";
        case ForkChoiceRejectReason::CANDIDATE_BEHIND_LOCAL_FINALITY:
            return "CANDIDATE_BEHIND_LOCAL_FINALITY";
        case ForkChoiceRejectReason::CANDIDATE_FINALITY_CONFLICT:
            return "CANDIDATE_FINALITY_CONFLICT";
        case ForkChoiceRejectReason::CANDIDATE_NOT_BETTER:
            return "CANDIDATE_NOT_BETTER";
        default:
            return "CANDIDATE_NOT_BETTER";
    }
}

ForkChoiceResult::ForkChoiceResult()
    : m_decision(ForkChoiceDecision::REJECT_CANDIDATE),
      m_rejectReason(ForkChoiceRejectReason::INVALID_CANDIDATE_CHAIN),
      m_detail("Uninitialized fork choice result.") {}

ForkChoiceResult ForkChoiceResult::keepLocal(
    std::string reason
) {
    ForkChoiceResult result;
    result.m_decision = ForkChoiceDecision::KEEP_LOCAL;
    result.m_rejectReason = ForkChoiceRejectReason::CANDIDATE_NOT_BETTER;
    result.m_detail = std::move(reason);
    return result;
}

ForkChoiceResult ForkChoiceResult::adoptCandidate(
    std::string reason
) {
    ForkChoiceResult result;
    result.m_decision = ForkChoiceDecision::ADOPT_CANDIDATE;
    result.m_rejectReason = ForkChoiceRejectReason::NONE;
    result.m_detail = std::move(reason);
    return result;
}

ForkChoiceResult ForkChoiceResult::equalChains(
    std::string reason
) {
    ForkChoiceResult result;
    result.m_decision = ForkChoiceDecision::EQUAL_CHAINS;
    result.m_rejectReason = ForkChoiceRejectReason::NONE;
    result.m_detail = std::move(reason);
    return result;
}

ForkChoiceResult ForkChoiceResult::rejectCandidate(
    ForkChoiceRejectReason reason,
    std::string detail
) {
    ForkChoiceResult result;
    result.m_decision = ForkChoiceDecision::REJECT_CANDIDATE;
    result.m_rejectReason = reason;
    result.m_detail = std::move(detail);
    return result;
}

ForkChoiceDecision ForkChoiceResult::decision() const {
    return m_decision;
}

ForkChoiceRejectReason ForkChoiceResult::rejectReason() const {
    return m_rejectReason;
}

const std::string& ForkChoiceResult::detail() const {
    return m_detail;
}

bool ForkChoiceResult::shouldAdoptCandidate() const {
    return m_decision == ForkChoiceDecision::ADOPT_CANDIDATE;
}

bool ForkChoiceResult::rejected() const {
    return m_decision == ForkChoiceDecision::REJECT_CANDIDATE;
}

std::string ForkChoiceResult::serialize() const {
    std::ostringstream oss;

    oss << "ForkChoiceResult{"
        << "decision=" << forkChoiceDecisionToString(m_decision)
        << ";rejectReason=" << forkChoiceRejectReasonToString(m_rejectReason)
        << ";detail=" << m_detail
        << "}";

    return oss.str();
}

ChainForkSummary ForkChoicePolicy::summarizeChain(
    const core::Blockchain& chain,
    const BlockFinalizationRegistry& finalizationRegistry
) {
    if (chain.empty() ||
        !chain.isTipValid() ||
        !finalizationRegistry.matchesBase(chain) ||
        !finalizationRegistry.isTipValid()) {
        return ChainForkSummary();
    }

    const std::uint64_t highestFinalizedHeight =
        finalizationRegistry.highestFinalizedHeight();

    ChainForkSummary summary(chain.size(), chain.tipHeight(), chain.tipHash());
    summary.m_baseHeight = chain.baseHeight();
    summary.m_baseHash = chain.baseHash();
    if (highestFinalizedHeight == chain.baseHeight()) {
        return summary;
    }

    const std::optional<FinalizedBlockRecord> record =
        finalizationRegistry.findRecordForHeight(highestFinalizedHeight);

    if (!record.has_value() ||
        !record->isStructurallyValid()) {
        return ChainForkSummary();
    }

    const auto block = chain.blockByHeight(highestFinalizedHeight);
    if (!block || !record->matchesBlock(*block)) {
        return ChainForkSummary();
    }

    summary.m_hasFinalizedCheckpoint = true;
    summary.m_finalizedCheckpoint = checkpointFromRecord(*record);
    return summary;
}

bool ForkChoicePolicy::checkpointMatchesChain(
    const core::Blockchain& chain,
    const FinalizedCheckpoint& checkpoint
) {
    if (!checkpoint.isValid() ||
        chain.empty() ||
        !chain.isTipValid()) {
        return false;
    }

    if (const auto* header = chain.checkpointHeader();
        header && checkpoint.blockIndex() == header->height()) {
        return header->hash() == checkpoint.blockHash() &&
               header->previousHash() == checkpoint.previousHash();
    }

    const std::optional<core::Block> block =
        chain.blockByHeight(checkpoint.blockIndex());
    if (!block.has_value()) {
        return false;
    }

    return block->hash() == checkpoint.blockHash() &&
           block->previousHash() == checkpoint.previousHash();
}

bool ForkChoicePolicy::candidateContainsLocalFinality(
    const core::Blockchain& candidateChain,
    const ChainForkSummary& localSummary
) {
    if (!localSummary.isValid() || candidateChain.empty() || !candidateChain.isTipValid()) {
        return false;
    }

    if (!localSummary.hasFinalizedCheckpoint()) {
        return !localSummary.baseHash().isZero() &&
               candidateChain.hashAtHeight(localSummary.baseHeight()) == localSummary.baseHash();
    }

    return checkpointMatchesChain(
        candidateChain,
        localSummary.finalizedCheckpoint()
    );
}

ForkChoiceResult ForkChoicePolicy::chooseBestChain(
    const core::Blockchain& localChain,
    const BlockFinalizationRegistry& localFinalizationRegistry,
    const core::Blockchain& candidateChain,
    const BlockFinalizationRegistry& candidateFinalizationRegistry
) {
    if (localChain.empty() ||
        !localChain.isValid(false)) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_LOCAL_CHAIN,
            "Local chain is empty or invalid."
        );
    }

    if (!localFinalizationRegistry.isValid()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_LOCAL_FINALIZATION_REGISTRY,
            "Local finalization registry is invalid."
        );
    }

    if (candidateChain.empty() ||
        !candidateChain.isValid(false)) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_CANDIDATE_CHAIN,
            "Candidate chain is empty or invalid."
        );
    }

    if (!candidateFinalizationRegistry.isValid()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_CANDIDATE_FINALIZATION_REGISTRY,
            "Candidate finalization registry is invalid."
        );
    }

    const ChainForkSummary localSummary =
        summarizeChain(
            localChain,
            localFinalizationRegistry
        );

    const ChainForkSummary candidateSummary =
        summarizeChain(
            candidateChain,
            candidateFinalizationRegistry
        );

    if (!localSummary.isValid()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_LOCAL_CHAIN,
            "Local chain summary is invalid."
        );
    }

    if (!candidateSummary.isValid()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::INVALID_CANDIDATE_CHAIN,
            "Candidate chain summary is invalid."
        );
    }

    const auto* localHeader = localChain.checkpointHeader();
    const auto* candidateHeader = candidateChain.checkpointHeader();
    if (localHeader && candidateHeader &&
        (localHeader->genesisConfigId() != candidateHeader->genesisConfigId() ||
         (localHeader->height() == candidateHeader->height() &&
          localHeader->checkpointId() != candidateHeader->checkpointId()))) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::CANDIDATE_CONFLICTS_WITH_LOCAL_FINALITY,
            "Candidate chain conflicts with the local checkpoint anchor."
        );
    }

    if (!candidateContainsLocalFinality(
            candidateChain,
            localSummary
        )) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::CANDIDATE_CONFLICTS_WITH_LOCAL_FINALITY,
            "Candidate chain does not contain local finalized checkpoint."
        );
    }

    if (candidateSummary.finalizedHeight() < localSummary.finalizedHeight()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::CANDIDATE_BEHIND_LOCAL_FINALITY,
            "Candidate finalized checkpoint is behind local finality."
        );
    }

    if (candidateSummary.finalizedHeight() == localSummary.finalizedHeight() &&
        candidateSummary.finalizedHash() != localSummary.finalizedHash()) {
        return ForkChoiceResult::rejectCandidate(
            ForkChoiceRejectReason::CANDIDATE_FINALITY_CONFLICT,
            "Candidate finality conflicts with local finality at same height."
        );
    }

    if (candidateSummary.finalizedHeight() > localSummary.finalizedHeight()) {
        return ForkChoiceResult::adoptCandidate(
            "Candidate has higher finalized checkpoint."
        );
    }

    if (candidateSummary.latestBlockIndex() > localSummary.latestBlockIndex()) {
        return ForkChoiceResult::adoptCandidate(
            "Candidate chain is longer and does not violate finality."
        );
    }

    if (candidateSummary.latestBlockIndex() == localSummary.latestBlockIndex() &&
        candidateSummary.latestBlockHash() == localSummary.latestBlockHash()) {
        return ForkChoiceResult::equalChains(
            "Candidate chain is identical at the latest block."
        );
    }

    return ForkChoiceResult::keepLocal(
        "Candidate is not better than local chain."
    );
}

std::string ChainForkSummary::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_chainSize);
  writer.writeUInt64(m_latestBlockIndex);
  writer.writeHash(m_latestBlockHash);
  writer.writeBool(m_hasFinalizedCheckpoint);
  writer.writeString(m_finalizedCheckpoint.encode());
  // Preserve the legacy encoding for summaries rooted at genesis.
  if (m_baseHeight != 0) {
    writer.writeUInt64(m_baseHeight);
    writer.writeHash(m_baseHash);
  }
  return writer.byteString();
}

std::string FinalizedCheckpoint::encode() const {
  serialization::CanonicalWriter writer;
  writer.writeUInt64(m_blockIndex);
  writer.writeHash(m_blockHash);
  writer.writeHash(m_previousHash);
  writer.writeUInt64(m_round);
  writer.writeInt64(m_finalizedAt);
  return writer.byteString();
}

} // namespace nodo::consensus
