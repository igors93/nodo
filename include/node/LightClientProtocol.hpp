#ifndef NODO_NODE_LIGHT_CLIENT_PROTOCOL_HPP
#define NODO_NODE_LIGHT_CLIENT_PROTOCOL_HPP

#include "consensus/BlockFinalizer.hpp"
#include "core/MerkleTree.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/SignatureProvider.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace nodo::node {

class LightClientHeader {
public:
  LightClientHeader();
  LightClientHeader(std::string networkName, std::string chainId,
                    crypto::Hash256 genesisConfigId, std::uint64_t height,
                    crypto::Hash256 blockHash, crypto::Hash256 previousHash,
                    std::optional<crypto::Hash256> stateRoot,
                    std::optional<crypto::Hash256> receiptsRoot,
                    std::int64_t timestamp, std::string headerBytes,
                    crypto::Hash256 validatorSetRoot,
                    std::string finalizedRecord,
                    std::string quorumCertificate);

  const std::string &networkName() const;
  const std::string &chainId() const;
  const crypto::Hash256 &genesisConfigId() const;
  std::uint64_t height() const;
  const crypto::Hash256 &blockHash() const;
  // The committed parent ID: all-zero exactly at height 0 (genesis).
  const crypto::Hash256 &previousHash() const;
  const std::optional<crypto::Hash256> &stateRoot() const;
  const std::optional<crypto::Hash256> &receiptsRoot() const;
  std::int64_t timestamp() const;
  // Canonical block header bytes: blockHash() is H("BLOCK", headerBytes()).
  const std::string &headerBytes() const;
  const crypto::Hash256 &validatorSetRoot() const;
  const std::string &finalizedRecord() const;
  const std::string &quorumCertificate() const;

  bool isValid() const;
  bool headerHashMatches() const;
  // External text form: byte fields are lowercase hex.
  std::string serializeJson() const;

private:
  std::string m_networkName;
  std::string m_chainId;
  crypto::Hash256 m_genesisConfigId;
  std::uint64_t m_height;
  crypto::Hash256 m_blockHash;
  crypto::Hash256 m_previousHash;
  std::optional<crypto::Hash256> m_stateRoot;
  std::optional<crypto::Hash256> m_receiptsRoot;
  std::int64_t m_timestamp;
  std::string m_headerBytes;
  crypto::Hash256 m_validatorSetRoot;
  std::string m_finalizedRecord;
  std::string m_quorumCertificate;
};

class LightClientAccountProof {
public:
  LightClientAccountProof();
  LightClientAccountProof(LightClientHeader header, std::string address,
                          std::string accountJson,
                          crypto::Hash256 accountRoot, core::MerkleProof proof);

  const LightClientHeader &header() const;
  const std::string &address() const;
  const std::string &accountJson() const;
  const crypto::Hash256 &accountRoot() const;
  const core::MerkleProof &proof() const;

  bool isValid() const;
  bool verifies() const;
  std::string serializeJson() const;

private:
  LightClientHeader m_header;
  std::string m_address;
  std::string m_accountJson;
  crypto::Hash256 m_accountRoot;
  core::MerkleProof m_proof;
};

class LightClientTransactionProof {
public:
  LightClientTransactionProof();
  LightClientTransactionProof(LightClientHeader header,
                              crypto::Hash256 transactionId,
                              std::string recordJson,
                              crypto::Hash256 recordsRoot,
                              core::MerkleProof proof,
                              std::size_t recordIndex,
                              std::string recordBytes);

  const LightClientHeader &header() const;
  const crypto::Hash256 &transactionId() const;
  const std::string &recordJson() const;
  const crypto::Hash256 &recordsRoot() const;
  const core::MerkleProof &proof() const;

  bool isValid() const;
  bool verifies() const;
  std::string serializeJson() const;

private:
  LightClientHeader m_header;
  crypto::Hash256 m_transactionId;
  std::string m_recordJson;
  crypto::Hash256 m_recordsRoot;
  core::MerkleProof m_proof;
  std::size_t m_recordIndex = 0;
  std::string m_recordBytes;
};

class LightClientProtocolVerifier {
public:
  // Structural verification only: field presence, header-payload hash,
  // height contiguity, previousHash linkage, and network/genesis identity.
  // Does not look inside quorumCertificate/finalizedRecord/validatorSetRoot
  // at all — a header with a garbage or mismatched QC still passes this on
  // its own. Kept for cheap pre-filtering and reused internally by
  // verifyFinalizedHeaderChain below.
  static bool verifyHeaderChain(const std::vector<LightClientHeader> &headers,
                                std::string *reason = nullptr);

  // Full verification of one finalized header: deserializes its embedded
  // FinalizedBlockRecord/QuorumCertificate (rejecting malformed data rather
  // than throwing), cross-checks that the header's standalone
  // quorumCertificate/validatorSetRoot fields agree with what is embedded in
  // finalizedRecord, that the record identifies this exact header
  // (height/blockHash/previousHash), and then cryptographically verifies
  // validator signatures, voting weight and validator_set_root against
  // validatorRegistryAtHeight — which must be the validator set that was
  // actually active at header.height(), never a "current" or unrelated
  // registry.
  static bool verifyFinalizedHeader(const LightClientHeader &header,
                                    const core::ValidatorRegistry
                                        &validatorRegistryAtHeight,
                                    const crypto::CryptoPolicy &policy,
                                    const crypto::SignatureProvider &provider,
                                    std::string *reason = nullptr);

  // verifyHeaderChain (hash-chain) plus verifyFinalizedHeader for every
  // header, each checked against the validator set recorded for ITS OWN
  // height in validatorSetHistory. This is what makes a validator-set
  // change partway through the range safe: every header is verified against
  // the set that actually produced its quorum certificate, not one shared
  // registry that would silently mis-verify headers on either side of a
  // transition.
  static bool
  verifyFinalizedHeaderChain(const std::vector<LightClientHeader> &headers,
                             const core::ValidatorSetHistory
                                 &validatorSetHistory,
                             const crypto::CryptoPolicy &policy,
                             const crypto::SignatureProvider &provider,
                             std::string *reason = nullptr);
};

} // namespace nodo::node

#endif
