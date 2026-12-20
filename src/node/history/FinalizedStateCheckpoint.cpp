#include "node/history/FinalizedStateCheckpoint.hpp"

#include "serialization/ObjectCodec.hpp"
#include "crypto/Hash256.hpp"
#include "consensus/QuorumThreshold.hpp"
#include "node/ValidatorLifecycle.hpp"
#include "serialization/CanonicalReader.hpp"
#include "serialization/CanonicalWriter.hpp"
#include "utils/JsonText.hpp"
#include "utils/SafeScalar.hpp"

#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::node {

namespace {

constexpr std::size_t kMaxBodyBytes = 4096;

bool isSafeName(const std::string &value) {
  return utils::isSafeIdentifier(value, 128, "_-.:/");
}


} // namespace

FinalizedStateCheckpoint::FinalizedStateCheckpoint()
    : m_fields(), m_quorumCertificate() {}

FinalizedStateCheckpoint::FinalizedStateCheckpoint(
    FinalizedStateCheckpointFields fields,
    consensus::QuorumCertificate quorumCertificate)
    : m_fields(std::move(fields)),
      m_quorumCertificate(std::move(quorumCertificate)) {}

const FinalizedStateCheckpointFields &FinalizedStateCheckpoint::fields() const {
  return m_fields;
}

const consensus::QuorumCertificate &
FinalizedStateCheckpoint::quorumCertificate() const {
  return m_quorumCertificate;
}

std::uint64_t FinalizedStateCheckpoint::height() const {
  return m_fields.height;
}

bool FinalizedStateCheckpoint::isStructurallyValid() const {
  const FinalizedStateCheckpointFields &f = m_fields;
  if (!isSafeName(f.networkName) || !isSafeName(f.chainId) ||
      f.genesisConfigId.isZero() || !isSafeName(f.protocolVersion) ||
      f.historyParametersId.isZero() || f.height == 0 ||
      f.blockTimestamp <= 0 || f.blockHash.isZero() ||
      f.previousBlockHash.isZero() || f.stateRoot.isZero() ||
      f.accountsRoot.isZero() || f.validatorSetRoot.isZero() ||
      f.nextValidatorSetRoot.isZero() ||
      f.consensusContextDigest.isZero() ||
      f.snapshotDigest.isZero() ||
      f.archiveIndexRoot.isZero()) {
    return false;
  }
  if (f.blockHeader && (!f.blockHeader->isValid() ||
      f.blockHeader->blockId() != f.blockHash || f.blockHeader->height != f.height ||
      f.blockHeader->parentId != f.previousBlockHash || f.blockHeader->timestamp != f.blockTimestamp ||
      f.blockHeader->stateRoot != f.stateRoot || !f.blockHeader->receiptsRoot ||
      !f.blockHeader->resources.baseFeePerUnit)) return false;
  if (f.epoch != ValidatorLifecycle::epochIndexForBlock(f.height)) {
    return false;
  }
  const bool firstCheckpoint =
      f.previousCheckpointHeight == 0 && !f.previousCheckpointId.has_value();
  const bool linkedCheckpoint = f.previousCheckpointHeight > 0 &&
                                f.previousCheckpointHeight < f.height &&
                                f.previousCheckpointId.has_value();
  if (!firstCheckpoint && !linkedCheckpoint) {
    return false;
  }
  const consensus::QuorumCertificate &qc = m_quorumCertificate;
  return qc.isStructurallyValid() && qc.blockIndex() == f.height &&
         qc.blockHash() == f.blockHash &&
         qc.previousHash() == f.previousBlockHash &&
         qc.validatorSetRoot() == f.validatorSetRoot;
}

std::vector<unsigned char> FinalizedStateCheckpoint::encodeBody() const {
  const FinalizedStateCheckpointFields &f = m_fields;
  serialization::CanonicalWriter writer = serialization::beginObject(
      serialization::ObjectKind::STATE_CHECKPOINT_BODY);
  writer.writeString(f.networkName);
  writer.writeString(f.chainId);
  writer.writeHash(f.genesisConfigId);
  writer.writeString(f.protocolVersion);
  writer.writeHash(f.historyParametersId);
  writer.writeUInt64(f.height);
  writer.writeUInt64(f.epoch);
  writer.writeHash(f.blockHash);
  writer.writeHash(f.previousBlockHash);
  writer.writeInt64(f.blockTimestamp);
  writer.writeHash(f.stateRoot);
  writer.writeHash(f.accountsRoot);
  writer.writeHash(f.validatorSetRoot);
  writer.writeHash(f.nextValidatorSetRoot);
  writer.writeHash(f.consensusContextDigest);
  writer.writeHash(f.snapshotDigest);
  writer.writeUInt64(f.archiveSealedSegmentCount);
  writer.writeHash(f.archiveIndexRoot);
  writer.writeUInt64(f.previousCheckpointHeight);
  serialization::writeOptionalHash(writer, f.previousCheckpointId);
  if (f.blockHeader) writer.writeString(f.blockHeader->encode());
  return writer.bytes();
}

crypto::Hash256 FinalizedStateCheckpoint::checkpointId() const {
  return crypto::taggedHash("HISTORY/CHECKPOINT", encodeBody());
}

std::vector<unsigned char> FinalizedStateCheckpoint::encode() const {
  serialization::CanonicalWriter writer =
      serialization::beginObject(serialization::ObjectKind::STATE_CHECKPOINT);
  writer.writeBytes(encodeBody());
  writer.writeString(m_quorumCertificate.encode());
  return writer.bytes();
}

FinalizedStateCheckpoint
FinalizedStateCheckpoint::decode(const std::vector<unsigned char> &bytes) {
  if (bytes.empty() || bytes.size() > kMaxEncodedBytes) {
    throw std::invalid_argument("Checkpoint encoding size is out of range.");
  }
  serialization::CanonicalReader outer = serialization::openObject(
      serialization::ObjectKind::STATE_CHECKPOINT, bytes, kMaxEncodedBytes);
  const std::vector<unsigned char> body = outer.readBytes();
  const std::string qcBytes = outer.readString();
  outer.requireFullyConsumed();

  serialization::CanonicalReader reader = serialization::openObject(
      serialization::ObjectKind::STATE_CHECKPOINT_BODY, body,
      kMaxBodyBytes);
  FinalizedStateCheckpointFields f;
  f.networkName = reader.readString();
  f.chainId = reader.readString();
  f.genesisConfigId = reader.readHash();
  f.protocolVersion = reader.readString();
  f.historyParametersId = reader.readHash();
  f.height = reader.readUInt64();
  f.epoch = reader.readUInt64();
  f.blockHash = reader.readHash();
  f.previousBlockHash = reader.readHash();
  f.blockTimestamp = reader.readInt64();
  f.stateRoot = reader.readHash();
  f.accountsRoot = reader.readHash();
  f.validatorSetRoot = reader.readHash();
  f.nextValidatorSetRoot = reader.readHash();
  f.consensusContextDigest = reader.readHash();
  f.snapshotDigest = reader.readHash();
  f.archiveSealedSegmentCount = reader.readUInt64();
  f.archiveIndexRoot = reader.readHash();
  f.previousCheckpointHeight = reader.readUInt64();
  f.previousCheckpointId = serialization::readOptionalHash(reader);
  if (reader.remaining()) f.blockHeader = core::BlockHeader::decode(reader.readString());
  reader.requireFullyConsumed();

  FinalizedStateCheckpoint checkpoint(
      std::move(f), consensus::QuorumCertificate::decode(qcBytes));
  if (!checkpoint.isStructurallyValid()) {
    throw std::invalid_argument("Checkpoint is structurally invalid.");
  }
  if (checkpoint.encode() != bytes) {
    throw std::invalid_argument("Checkpoint encoding is not canonical.");
  }
  return checkpoint;
}

std::string FinalizedStateCheckpoint::serializeJson() const {
  using utils::jsonString;
  const FinalizedStateCheckpointFields &f = m_fields;
  std::ostringstream oss;
  oss << "{\"checkpointId\":" << jsonString(checkpointId().toHex())
      << ",\"networkName\":" << jsonString(f.networkName)
      << ",\"chainId\":" << jsonString(f.chainId)
      << ",\"genesisConfigId\":" << jsonString(f.genesisConfigId.toHex())
      << ",\"protocolVersion\":" << jsonString(f.protocolVersion)
      << ",\"historyParametersId\":" << jsonString(f.historyParametersId.toHex())
      << ",\"height\":" << f.height << ",\"epoch\":" << f.epoch
      << ",\"blockHash\":" << jsonString(f.blockHash.toHex())
      << ",\"previousBlockHash\":" << jsonString(f.previousBlockHash.toHex())
      << ",\"blockTimestamp\":" << f.blockTimestamp
      << ",\"stateRoot\":" << jsonString(f.stateRoot.toHex())
      << ",\"accountsRoot\":" << jsonString(f.accountsRoot.toHex())
      << ",\"validatorSetRoot\":" << jsonString(f.validatorSetRoot.toHex())
      << ",\"nextValidatorSetRoot\":"
      << jsonString(f.nextValidatorSetRoot.toHex())
      << ",\"consensusContextDigest\":" << jsonString(f.consensusContextDigest.toHex())
      << ",\"snapshotDigest\":" << jsonString(f.snapshotDigest.toHex())
      << ",\"archiveSealedSegmentCount\":" << f.archiveSealedSegmentCount
      << ",\"archiveIndexRoot\":" << jsonString(f.archiveIndexRoot.toHex())
      << ",\"previousCheckpointHeight\":" << f.previousCheckpointHeight
      << ",\"previousCheckpointId\":" << jsonString(f.previousCheckpointId.has_value()
                        ? f.previousCheckpointId->toHex()
                        : std::string())
      << ",\"quorumCertificate\":{\"round\":" << m_quorumCertificate.round()
      << ",\"voteCount\":" << m_quorumCertificate.voteCount()
      << ",\"signedVotingWeight\":"
      << m_quorumCertificate.signedVotingWeight()
      << ",\"requiredVotingWeight\":"
      << m_quorumCertificate.requiredVotingWeight() << "}}";
  return oss.str();
}

std::string
checkpointVerificationStatusToString(CheckpointVerificationStatus status) {
  switch (status) {
  case CheckpointVerificationStatus::ACCEPTED:
    return "ACCEPTED";
  case CheckpointVerificationStatus::MALFORMED:
    return "MALFORMED";
  case CheckpointVerificationStatus::IDENTITY_MISMATCH:
    return "IDENTITY_MISMATCH";
  case CheckpointVerificationStatus::PARAMETERS_MISMATCH:
    return "PARAMETERS_MISMATCH";
  case CheckpointVerificationStatus::NOT_CHECKPOINT_HEIGHT:
    return "NOT_CHECKPOINT_HEIGHT";
  case CheckpointVerificationStatus::CERTIFICATE_MISMATCH:
    return "CERTIFICATE_MISMATCH";
  case CheckpointVerificationStatus::CERTIFICATE_INVALID:
    return "CERTIFICATE_INVALID";
  case CheckpointVerificationStatus::VALIDATOR_SET_MISMATCH:
    return "VALIDATOR_SET_MISMATCH";
  case CheckpointVerificationStatus::LINK_MISMATCH:
    return "LINK_MISMATCH";
  case CheckpointVerificationStatus::ANCHOR_MISMATCH:
    return "ANCHOR_MISMATCH";
  case CheckpointVerificationStatus::STALE_ANCHOR:
    return "STALE_ANCHOR";
  case CheckpointVerificationStatus::CONFLICT:
    return "CONFLICT";
  case CheckpointVerificationStatus::STATE_MISMATCH:
    return "STATE_MISMATCH";
  case CheckpointVerificationStatus::CONSENSUS_CONTEXT_MISMATCH:
    return "CONSENSUS_CONTEXT_MISMATCH";
  case CheckpointVerificationStatus::SNAPSHOT_DIGEST_MISMATCH:
    return "SNAPSHOT_DIGEST_MISMATCH";
  case CheckpointVerificationStatus::BLOCK_MISMATCH:
    return "BLOCK_MISMATCH";
  }
  return "MALFORMED";
}

CheckpointVerificationResult::CheckpointVerificationResult(
    CheckpointVerificationStatus status, std::string reason)
    : m_status(status), m_reason(std::move(reason)) {}

CheckpointVerificationResult CheckpointVerificationResult::accepted() {
  return CheckpointVerificationResult(CheckpointVerificationStatus::ACCEPTED,
                                      "");
}

CheckpointVerificationResult
CheckpointVerificationResult::rejected(CheckpointVerificationStatus status,
                                       std::string reason) {
  return CheckpointVerificationResult(status, std::move(reason));
}

CheckpointVerificationStatus CheckpointVerificationResult::status() const {
  return m_status;
}
const std::string &CheckpointVerificationResult::reason() const {
  return m_reason;
}
bool CheckpointVerificationResult::isAccepted() const {
  return m_status == CheckpointVerificationStatus::ACCEPTED;
}

CheckpointVerificationResult FinalizedStateCheckpointVerifier::verifyIdentity(
    const FinalizedStateCheckpoint &checkpoint,
    const config::GenesisConfig &genesisConfig,
    const config::HistoryParameters &parameters) {
  using Status = CheckpointVerificationStatus;
  if (!checkpoint.isStructurallyValid()) {
    return CheckpointVerificationResult::rejected(
        Status::MALFORMED, "checkpoint or its QC is structurally invalid");
  }
  const FinalizedStateCheckpointFields &f = checkpoint.fields();
  const config::NetworkParameters &network = genesisConfig.networkParameters();
  if (!genesisConfig.isValid() ||
      f.genesisConfigId != genesisConfig.deterministicId() ||
      f.chainId != network.chainId() ||
      f.networkName != network.networkName() ||
      f.protocolVersion != network.protocolVersion()) {
    return CheckpointVerificationResult::rejected(
        Status::IDENTITY_MISMATCH,
        "checkpoint belongs to a different network, genesis or protocol");
  }
  if (!parameters.isValid() ||
      parameters.networkName() != network.networkName() ||
      f.historyParametersId != parameters.deterministicId()) {
    return CheckpointVerificationResult::rejected(
        Status::PARAMETERS_MISMATCH,
        "checkpoint was built with different history parameters");
  }
  if (!parameters.isCheckpointHeight(f.height)) {
    return CheckpointVerificationResult::rejected(
        Status::NOT_CHECKPOINT_HEIGHT,
        "height " + std::to_string(f.height) +
            " is not on the checkpoint schedule");
  }
  const std::uint64_t interval = parameters.checkpointIntervalBlocks();
  const bool expectedFirst = f.height == interval;
  if ((expectedFirst && f.previousCheckpointHeight != 0) ||
      (!expectedFirst && f.previousCheckpointHeight != f.height - interval)) {
    return CheckpointVerificationResult::rejected(
        Status::LINK_MISMATCH,
        "checkpoint does not link to the previous scheduled checkpoint");
  }
  if (f.archiveSealedSegmentCount != parameters.sealedSegmentCount(f.height)) {
    return CheckpointVerificationResult::rejected(
        Status::MALFORMED,
        "checkpoint archive index does not cover every sealed segment");
  }
  const consensus::QuorumCertificate &qc = checkpoint.quorumCertificate();
  if (qc.requiredVotingWeight() !=
      consensus::QuorumThreshold::requiredWeight(qc.totalVotingWeight())) {
    return CheckpointVerificationResult::rejected(
        Status::CERTIFICATE_MISMATCH,
        "checkpoint QC names a noncanonical quorum");
  }
  return CheckpointVerificationResult::accepted();
}

CheckpointVerificationResult FinalizedStateCheckpointVerifier::verifyCertificate(
    const FinalizedStateCheckpoint &checkpoint,
    const core::ValidatorRegistry &validatorSetAtHeight,
    const crypto::ProtocolCryptoContext &cryptoContext) {
  using Status = CheckpointVerificationStatus;
  if (!checkpoint.isStructurallyValid()) {
    return CheckpointVerificationResult::rejected(
        Status::MALFORMED, "checkpoint or its QC is structurally invalid");
  }
  if (!validatorSetAtHeight.isValid() ||
      validatorSetAtHeight.validatorSetRoot() !=
          checkpoint.fields().validatorSetRoot) {
    return CheckpointVerificationResult::rejected(
        Status::VALIDATOR_SET_MISMATCH,
        "validator set does not match the checkpoint's committed set root");
  }
  if (checkpoint.quorumCertificate().decision() !=
          consensus::ValidatorVoteDecision::PRECOMMIT ||
      !checkpoint.quorumCertificate().allVotesAtOrAfter(checkpoint.fields().blockTimestamp)) {
    return CheckpointVerificationResult::rejected(
        Status::CERTIFICATE_INVALID,
        "checkpoint requires precommits at or after its block timestamp");
  }
  if (!cryptoContext.isValid() ||
      !checkpoint.quorumCertificate().verify(
          validatorSetAtHeight, cryptoContext.policy(),
          cryptoContext.validatorSignatureProvider())) {
    return CheckpointVerificationResult::rejected(
        Status::CERTIFICATE_INVALID,
        "checkpoint QC signatures or voting weight do not verify");
  }
  return CheckpointVerificationResult::accepted();
}

CheckpointVerificationResult FinalizedStateCheckpointVerifier::verifyLink(
    const FinalizedStateCheckpoint &checkpoint,
    const FinalizedStateCheckpoint &previous) {
  const FinalizedStateCheckpointFields &f = checkpoint.fields();
  const FinalizedStateCheckpointFields &p = previous.fields();
  if (!checkpoint.isStructurallyValid() || !previous.isStructurallyValid() ||
      f.previousCheckpointHeight != p.height ||
      f.previousCheckpointId != previous.checkpointId() ||
      f.chainId != p.chainId || f.genesisConfigId != p.genesisConfigId ||
      f.archiveSealedSegmentCount < p.archiveSealedSegmentCount) {
    return CheckpointVerificationResult::rejected(
        CheckpointVerificationStatus::LINK_MISMATCH,
        "checkpoint does not extend the previous checkpoint");
  }
  return CheckpointVerificationResult::accepted();
}

} // namespace nodo::node
