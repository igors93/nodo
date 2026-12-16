#include "utils/HashString.hpp"
#include "node/LightClientProtocol.hpp"

#include "utils/JsonText.hpp"

#include "core/Block.hpp"
#include "core/LedgerRecord.hpp"
#include "core/SparseMerkleTree.hpp"
#include "core/StateRootCalculator.hpp"
#include "crypto/Hash256.hpp"
#include "serialization/FieldCodec.hpp"

#include <exception>
#include <sstream>
#include <utility>

namespace nodo::node {
namespace {



using utils::jsonString;

std::string merkleProofJson(const core::MerkleProof &proof) {
  std::ostringstream oss;
  oss << "{\"leafHash\":" << jsonString(proof.leafHash().toHex())
      << ",\"reconstructedRoot\":";
  if (proof.isValid()) {
    oss << jsonString(proof.reconstructRoot().toHex());
  } else {
    oss << "null";
  }
  if (proof.isOrdered()) {
    oss << ",\"treeSize\":" << proof.treeSize()
        << ",\"leafIndex\":" << proof.leafIndex();
  }
  oss << ",\"steps\":[";
  const auto &steps = proof.steps();
  for (std::size_t i = 0; i < steps.size(); ++i) {
    if (i > 0) {
      oss << ",";
    }
    oss << "{\"siblingHash\":" << jsonString(steps[i].siblingHash.toHex())
        << ",\"siblingIsLeft\":" << (steps[i].siblingIsLeft ? "true" : "false")
        << "}";
  }
  oss << "]}";
  return oss.str();
}

} // namespace

LightClientHeader::LightClientHeader() : m_height(0), m_timestamp(0) {}

LightClientHeader::LightClientHeader(
    std::string networkName, std::string chainId, std::string genesisConfigId,
    std::uint64_t height, crypto::Hash256 blockHash,
    crypto::Hash256 previousHash, std::optional<crypto::Hash256> stateRoot,
    std::optional<crypto::Hash256> receiptsRoot, std::int64_t timestamp,
    std::string headerPayload, crypto::Hash256 validatorSetRoot,
    std::string finalizedRecord, std::string quorumCertificate)
    : m_networkName(std::move(networkName)), m_chainId(std::move(chainId)),
      m_genesisConfigId(std::move(genesisConfigId)), m_height(height),
      m_blockHash(blockHash), m_previousHash(previousHash),
      m_stateRoot(stateRoot), m_receiptsRoot(receiptsRoot),
      m_timestamp(timestamp), m_headerPayload(std::move(headerPayload)),
      m_validatorSetRoot(validatorSetRoot),
      m_finalizedRecord(std::move(finalizedRecord)),
      m_quorumCertificate(std::move(quorumCertificate)) {}

const std::string &LightClientHeader::networkName() const {
  return m_networkName;
}
const std::string &LightClientHeader::chainId() const { return m_chainId; }
const std::string &LightClientHeader::genesisConfigId() const {
  return m_genesisConfigId;
}
std::uint64_t LightClientHeader::height() const { return m_height; }
const crypto::Hash256 &LightClientHeader::blockHash() const {
  return m_blockHash;
}
const crypto::Hash256 &LightClientHeader::previousHash() const {
  return m_previousHash;
}
const std::optional<crypto::Hash256> &LightClientHeader::stateRoot() const {
  return m_stateRoot;
}
const std::optional<crypto::Hash256> &LightClientHeader::receiptsRoot() const {
  return m_receiptsRoot;
}
std::int64_t LightClientHeader::timestamp() const { return m_timestamp; }
const std::string &LightClientHeader::headerPayload() const {
  return m_headerPayload;
}
const crypto::Hash256 &LightClientHeader::validatorSetRoot() const {
  return m_validatorSetRoot;
}
const std::string &LightClientHeader::finalizedRecord() const {
  return m_finalizedRecord;
}
const std::string &LightClientHeader::quorumCertificate() const {
  return m_quorumCertificate;
}

bool LightClientHeader::isValid() const {
  // The parent ID is all-zero exactly for the genesis header (height 0).
  return !m_networkName.empty() && !m_chainId.empty() &&
         !m_genesisConfigId.empty() && !m_blockHash.isZero() &&
         m_previousHash.isZero() == (m_height == 0) &&
         !m_headerPayload.empty() && !m_validatorSetRoot.isZero() &&
         !m_finalizedRecord.empty() && !m_quorumCertificate.empty() &&
         m_timestamp > 0;
}

bool LightClientHeader::headerHashMatches() const {
  if (m_headerPayload.empty() ||
      m_previousHash.isZero() != (m_height == 0) ||
      crypto::sha256(m_headerPayload) != m_blockHash) {
    return false;
  }
  try {
    const std::string count = serialization::FieldCodec::extractField(
        m_headerPayload, "recordCount");
    const std::string root = serialization::FieldCodec::extractField(
        m_headerPayload, "recordsMerkleRoot");
    if (!core::Block::isCanonicalCommitmentRoot(root) ||
        count.empty() || count.front() == '0') {
      return false;
    }
    const auto parsed = std::stoull(count);
    if (parsed == 0 || parsed > core::Block::MAX_RECORDS ||
        count != std::to_string(parsed)) {
      return false;
    }
    const std::string expected =
        "BlockHeader{index=" + std::to_string(m_height) +
        ";previousHash=" + m_previousHash.toHex() +
        ";timestamp=" + std::to_string(m_timestamp) +
        ";recordCount=" + count + ";recordsMerkleRoot=" + root +
        ";stateRoot=" + core::optionalRootToText(m_stateRoot) +
        ";receiptsRoot=" + core::optionalRootToText(m_receiptsRoot) + "}";
    return expected == m_headerPayload;
  } catch (...) {
    return false;
  }
}

std::string LightClientHeader::serializeJson() const {
  std::ostringstream oss;
  oss << "{"
      << "\"networkName\":" << jsonString(m_networkName)
      << ",\"chainId\":" << jsonString(m_chainId)
      << ",\"genesisConfigId\":" << jsonString(m_genesisConfigId)
      << ",\"height\":" << m_height
      << ",\"blockHash\":" << jsonString(m_blockHash.toHex())
      << ",\"previousHash\":" << jsonString(m_previousHash.toHex())
      << ",\"stateRoot\":" << jsonString(core::optionalRootToText(m_stateRoot))
      << ",\"receiptsRoot\":"
      << jsonString(core::optionalRootToText(m_receiptsRoot))
      << ",\"timestamp\":" << m_timestamp
      << ",\"validatorSetRoot\":" << jsonString(m_validatorSetRoot.toHex())
      << ",\"headerPayload\":" << jsonString(m_headerPayload)
      << ",\"quorumCertificate\":" << jsonString(m_quorumCertificate)
      << ",\"finalizedRecord\":" << jsonString(m_finalizedRecord)
      << ",\"headerHashVerified\":" << (headerHashMatches() ? "true" : "false")
      << "}";
  return oss.str();
}

LightClientAccountProof::LightClientAccountProof() = default;

LightClientAccountProof::LightClientAccountProof(LightClientHeader header,
                                                 std::string address,
                                                 std::string accountJson,
                                                 crypto::Hash256 accountRoot,
                                                 core::MerkleProof proof)
    : m_header(std::move(header)), m_address(std::move(address)),
      m_accountJson(std::move(accountJson)), m_accountRoot(accountRoot),
      m_proof(std::move(proof)) {}

const LightClientHeader &LightClientAccountProof::header() const {
  return m_header;
}
const std::string &LightClientAccountProof::address() const {
  return m_address;
}
const std::string &LightClientAccountProof::accountJson() const {
  return m_accountJson;
}
const crypto::Hash256 &LightClientAccountProof::accountRoot() const {
  return m_accountRoot;
}
const core::MerkleProof &LightClientAccountProof::proof() const {
  return m_proof;
}

bool LightClientAccountProof::isValid() const {
  return m_header.isValid() && !m_address.empty() &&
         m_address.find('\0') == std::string::npos && !m_accountJson.empty() &&
         !m_accountRoot.isZero() && m_proof.isValid();
}

bool LightClientAccountProof::verifies() const {
  return isValid() && m_header.headerHashMatches() &&
         core::SparseMerkleTree::verifyProof(
             core::StateRootCalculator::addressKey(m_address),
             m_proof.leafHash(), m_accountRoot, m_proof);
}

std::string LightClientAccountProof::serializeJson() const {
  std::ostringstream oss;
  oss << "{\"header\":" << m_header.serializeJson()
      << ",\"address\":" << jsonString(m_address)
      << ",\"account\":" << m_accountJson
      << ",\"accountRoot\":" << jsonString(m_accountRoot.toHex())
      << ",\"proof\":" << merkleProofJson(m_proof)
      << ",\"verified\":" << (verifies() ? "true" : "false") << "}";
  return oss.str();
}

LightClientTransactionProof::LightClientTransactionProof() = default;

LightClientTransactionProof::LightClientTransactionProof(
    LightClientHeader header, crypto::Hash256 transactionId,
    std::string recordJson, crypto::Hash256 recordsRoot,
    core::MerkleProof proof, std::size_t recordIndex,
    std::string serializedRecord)
    : m_header(std::move(header)), m_transactionId(transactionId),
      m_recordJson(std::move(recordJson)), m_recordsRoot(recordsRoot),
      m_proof(std::move(proof)),
      m_recordIndex(recordIndex),
      m_serializedRecord(std::move(serializedRecord)) {}

const LightClientHeader &LightClientTransactionProof::header() const {
  return m_header;
}
const crypto::Hash256 &LightClientTransactionProof::transactionId() const {
  return m_transactionId;
}
const std::string &LightClientTransactionProof::recordJson() const {
  return m_recordJson;
}
const crypto::Hash256 &LightClientTransactionProof::recordsRoot() const {
  return m_recordsRoot;
}
const core::MerkleProof &LightClientTransactionProof::proof() const {
  return m_proof;
}

bool LightClientTransactionProof::isValid() const {
  return m_header.isValid() && !m_transactionId.isZero() &&
         !m_recordJson.empty() && !m_recordsRoot.isZero() && m_proof.isValid() &&
         m_recordIndex < core::Block::MAX_RECORDS &&
         !m_serializedRecord.empty();
}

bool LightClientTransactionProof::verifies() const {
  if (!isValid() || !m_header.headerHashMatches() ||
       !m_proof.isOrdered() || m_proof.leafIndex() != m_recordIndex ||
       !m_proof.verify(m_recordsRoot)) {
    return false;
  }
  try {
    const auto recordCount = std::stoull(
        serialization::FieldCodec::extractField(
            m_header.headerPayload(), "recordCount"));
    if (crypto::Hash256::fromHex(serialization::FieldCodec::extractField(
            m_header.headerPayload(), "recordsMerkleRoot")) != m_recordsRoot ||
        m_recordIndex >= recordCount || m_proof.treeSize() != recordCount ||
        m_proof.leafHash() !=
            core::MerkleTree::hashOrderedLeaf(m_recordIndex,
                                              m_serializedRecord)) {
      return false;
    }
    const auto record = core::LedgerRecord::deserialize(m_serializedRecord);
    if (!record ||
        (record->id() != m_transactionId &&
         record->sourceTransactionId() != m_transactionId)) {
      return false;
    }
    const std::string expectedJson =
        "{\"id\":" + jsonString(record->id().toHex()) +
        ",\"sourceId\":" + jsonString(record->sourceId()) +
        ",\"type\":" +
        jsonString(core::ledgerRecordTypeToString(record->type())) +
        ",\"payloadHash\":" + jsonString(record->payloadHash().toHex()) +
        ",\"timestamp\":" + std::to_string(record->timestamp()) + "}";
    return expectedJson == m_recordJson;
  } catch (...) {
    return false;
  }
}

std::string LightClientTransactionProof::serializeJson() const {
  std::ostringstream oss;
  oss << "{\"header\":" << m_header.serializeJson()
      << ",\"transactionId\":" << jsonString(m_transactionId.toHex())
      << ",\"record\":" << m_recordJson
      << ",\"recordIndex\":" << m_recordIndex
      << ",\"serializedRecord\":" << jsonString(m_serializedRecord)
      << ",\"recordsRoot\":" << jsonString(m_recordsRoot.toHex())
      << ",\"proof\":" << merkleProofJson(m_proof)
      << ",\"verified\":" << (verifies() ? "true" : "false") << "}";
  return oss.str();
}

bool LightClientProtocolVerifier::verifyHeaderChain(
    const std::vector<LightClientHeader> &headers, std::string *reason) {
  if (headers.empty()) {
    if (reason != nullptr)
      *reason = "header range is empty";
    return false;
  }
  for (std::size_t i = 0; i < headers.size(); ++i) {
    const LightClientHeader &header = headers[i];
    if (!header.isValid()) {
      if (reason != nullptr)
        *reason = "invalid light-client header at index " + std::to_string(i);
      return false;
    }
    if (!header.headerHashMatches()) {
      if (reason != nullptr)
        *reason = "block hash does not match header payload at height " +
                  std::to_string(header.height());
      return false;
    }
    if (i > 0) {
      const LightClientHeader &previous = headers[i - 1];
      if (header.height() != previous.height() + 1) {
        if (reason != nullptr)
          *reason = "non-contiguous light-client header range";
        return false;
      }
      if (header.previousHash() != previous.blockHash()) {
        if (reason != nullptr)
          *reason = "broken previous-hash link at height " +
                    std::to_string(header.height());
        return false;
      }
      if (header.chainId() != previous.chainId() ||
          header.genesisConfigId() != previous.genesisConfigId()) {
        if (reason != nullptr)
          *reason = "header range crosses network or genesis boundary";
        return false;
      }
    }
  }
  if (reason != nullptr)
    *reason = "verified";
  return true;
}

bool LightClientProtocolVerifier::verifyFinalizedHeader(
    const LightClientHeader &header,
    const core::ValidatorRegistry &validatorRegistryAtHeight,
    const crypto::CryptoPolicy &policy, const crypto::SignatureProvider &provider,
    std::string *reason) {
  if (!header.isValid() || !header.headerHashMatches()) {
    if (reason != nullptr)
      *reason = "invalid light-client header";
    return false;
  }

  consensus::FinalizedBlockRecord record;
  try {
    record = consensus::FinalizedBlockRecord::deserialize(header.finalizedRecord());
  } catch (const std::exception &error) {
    if (reason != nullptr)
      *reason = std::string("malformed finalized record at height ") +
                std::to_string(header.height()) + ": " + error.what();
    return false;
  }

  consensus::QuorumCertificate certificate;
  try {
    certificate =
        consensus::QuorumCertificate::deserialize(header.quorumCertificate());
  } catch (const std::exception &error) {
    if (reason != nullptr)
      *reason = std::string("malformed quorum certificate at height ") +
                std::to_string(header.height()) + ": " + error.what();
    return false;
  }

  if (certificate.serialize() != record.quorumCertificate().serialize()) {
    if (reason != nullptr)
      *reason = "header quorum certificate does not match the certificate "
                "embedded in its finalized record at height " +
                std::to_string(header.height());
    return false;
  }

  if (header.validatorSetRoot() != certificate.validatorSetRoot()) {
    if (reason != nullptr)
      *reason = "header validator_set_root does not match the quorum "
                "certificate's validator_set_root at height " +
                std::to_string(header.height());
    return false;
  }

  if (record.blockIndex() != header.height() ||
      record.blockHash() != header.blockHash() ||
      record.previousHash() != header.previousHash()) {
    if (reason != nullptr)
      *reason = "finalized record does not identify this header at height " +
                std::to_string(header.height());
    return false;
  }

  if (!record.verify(validatorRegistryAtHeight, policy, provider)) {
    if (reason != nullptr)
      *reason = "quorum certificate failed cryptographic verification at "
                "height " +
                std::to_string(header.height());
    return false;
  }

  if (reason != nullptr)
    *reason = "verified";
  return true;
}

bool LightClientProtocolVerifier::verifyFinalizedHeaderChain(
    const std::vector<LightClientHeader> &headers,
    const core::ValidatorSetHistory &validatorSetHistory,
    const crypto::CryptoPolicy &policy, const crypto::SignatureProvider &provider,
    std::string *reason) {
  if (!verifyHeaderChain(headers, reason)) {
    return false;
  }

  for (const LightClientHeader &header : headers) {
    if (!validatorSetHistory.hasSet(header.height())) {
      if (reason != nullptr)
        *reason = "no recorded validator set for height " +
                  std::to_string(header.height());
      return false;
    }

    std::string headerReason;
    if (!verifyFinalizedHeader(header, validatorSetHistory.setAt(header.height()),
                               policy, provider, &headerReason)) {
      if (reason != nullptr)
        *reason = headerReason;
      return false;
    }
  }

  if (reason != nullptr)
    *reason = "verified";
  return true;
}

} // namespace nodo::node
