#include "node/LightClientService.hpp"

#include "utils/JsonText.hpp"

#include "core/MerkleTree.hpp"
#include "core/StateRootCalculator.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <utility>

namespace nodo::node {
namespace {

using utils::jsonString;

std::string jsonError(const std::string &message) {
  return "{\"error\":" + jsonString(message) + "}";
}

std::string recordJson(const core::LedgerRecord &record) {
  std::ostringstream oss;
  oss << "{"
      << "\"id\":" << jsonString(record.id().toHex())
      << ",\"sourceId\":" << jsonString(record.sourceId()) << ",\"type\":"
      << jsonString(core::ledgerRecordTypeToString(record.type()))
      << ",\"payloadHash\":" << jsonString(record.payloadHash().toHex())
      << ",\"timestamp\":" << record.timestamp() << "}";
  return oss.str();
}

std::string accountJson(const core::AccountState &account) {
  std::ostringstream oss;
  oss << "{"
      << "\"address\":" << jsonString(account.address())
      << ",\"balance\":" << account.balance().rawUnits()
      << ",\"nonce\":" << account.nonce() << "}";
  return oss.str();
}

std::uint64_t safeMinimumFeeRaw(const NodeRuntime &runtime) {
  return runtime.effectiveMinimumFeeRawUnits();
}

std::int64_t minimumFeeForAccountView(const NodeRuntime &runtime) {
  const std::uint64_t raw = safeMinimumFeeRaw(runtime);
  if (raw >
      static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    return std::numeric_limits<std::int64_t>::max();
  }
  return static_cast<std::int64_t>(raw);
}

LightClientHeader buildHeader(const NodeRuntime &runtime,
                              const core::Block &block,
                              const consensus::FinalizedBlockRecord &record) {
  const config::GenesisConfig &genesis = runtime.config().genesisConfig();
  const config::NetworkParameters &network = genesis.networkParameters();
  const crypto::Hash256 validatorSetRoot =
      record.quorumCertificate().validatorSetRoot().isZero()
          ? runtime.validatorRegistry().validatorSetRoot()
          : record.quorumCertificate().validatorSetRoot();
  return LightClientHeader(
      network.networkName(), network.chainId(), genesis.deterministicId(),
      block.index(), block.hash(), block.previousHash(), block.stateRoot(),
      block.receiptsRoot(), block.timestamp(), block.headerPayload(),
      validatorSetRoot, record.serialize(),
      record.quorumCertificate().serialize());
}

crypto::ProtocolCryptoContext cryptoContextFor(const NodeRuntime &runtime) {
  return crypto::ProtocolCryptoContext::fromNetworkName(
      runtime.config().genesisConfig().networkParameters().networkName());
}

// Cryptographically verifies the header range against the validator set
// that was actually active at each header's height (see
// LightClientProtocolVerifier::verifyFinalizedHeaderChain), falling back to
// structural-only verification only if this node's crypto context itself is
// unavailable — the caller can tell the difference from the reason string.
std::string headersJson(const NodeRuntime &runtime,
                        const std::vector<LightClientHeader> &headers) {
  std::ostringstream oss;
  std::string reason;
  bool verified = false;
  const crypto::ProtocolCryptoContext cryptoContext = cryptoContextFor(runtime);
  if (cryptoContext.isValid()) {
    verified = LightClientProtocolVerifier::verifyFinalizedHeaderChain(
        headers, runtime.validatorSetHistory(), cryptoContext.policy(),
        cryptoContext.validatorSignatureProvider(), &reason);
  } else {
    LightClientProtocolVerifier::verifyHeaderChain(headers, &reason);
    reason = "cryptographic verification unavailable (" +
             cryptoContext.rejectionReason() + "); structural check only: " +
             reason;
  }
  oss << "{\"headers\":[";
  for (std::size_t i = 0; i < headers.size(); ++i) {
    if (i > 0) {
      oss << ",";
    }
    oss << headers[i].serializeJson();
  }
  oss << "],\"count\":" << headers.size()
      << ",\"verified\":" << (verified ? "true" : "false")
      << ",\"reason\":" << jsonString(reason) << "}";
  return oss.str();
}

core::MerkleProof
buildOrderedMerkleProof(const std::vector<std::string> &payloads,
                        std::size_t targetIndex) {
  if (payloads.empty() || targetIndex >= payloads.size()) {
    return core::MerkleProof();
  }
  std::vector<crypto::Hash256> level;
  level.reserve(payloads.size());
  for (std::size_t i = 0; i < payloads.size(); ++i) {
    level.push_back(core::MerkleTree::hashOrderedLeaf(i, payloads[i]));
  }

  const crypto::Hash256 leafHash = level[targetIndex];
  std::vector<core::MerkleProofStep> steps;
  while (level.size() > 1) {
    const bool isRightChild = (targetIndex % 2) == 1;
    std::size_t siblingIndex = isRightChild ? targetIndex - 1 : targetIndex + 1;
    if (siblingIndex >= level.size()) {
      siblingIndex = targetIndex;
    }
    steps.push_back(core::MerkleProofStep{level[siblingIndex], isRightChild});

    std::vector<crypto::Hash256> next;
    next.reserve((level.size() + 1) / 2);
    for (std::size_t i = 0; i < level.size(); i += 2) {
      const crypto::Hash256 &left = level[i];
      const crypto::Hash256 &right =
          (i + 1 < level.size()) ? level[i + 1] : level[i];
      next.push_back(core::MerkleTree::hashNode(left, right));
    }
    targetIndex /= 2;
    level = std::move(next);
  }

  return core::MerkleProof(leafHash, steps);
}

} // namespace

std::optional<LightClientHeader>
LightClientService::headerAt(const NodeRuntime &runtime, std::uint64_t height) {
  const auto blockOpt = runtime.blockchain().blockByHeight(height);
  if (!blockOpt.has_value()) {
    return std::nullopt;
  }
  const consensus::FinalizedBlockRecord *record =
      runtime.finalizationRegistry().recordForHeight(height);
  if (record == nullptr || !record->matchesBlock(blockOpt.value()) ||
      !record->isStructurallyValid()) {
    return std::nullopt;
  }
  return buildHeader(runtime, blockOpt.value(), *record);
}

std::vector<LightClientHeader>
LightClientService::headerRange(const NodeRuntime &runtime,
                                std::uint64_t fromHeight,
                                std::uint64_t maxHeaders) {
  maxHeaders =
      std::min<std::uint64_t>(std::max<std::uint64_t>(maxHeaders, 1), 512);
  std::vector<LightClientHeader> headers;
  headers.reserve(static_cast<std::size_t>(maxHeaders));
  const std::uint64_t highestFinalized =
      runtime.finalizationRegistry().highestFinalizedHeight();
  for (std::uint64_t height = fromHeight;
       height <= highestFinalized && headers.size() < maxHeaders; ++height) {
    const auto header = headerAt(runtime, height);
    if (!header.has_value()) {
      break;
    }
    headers.push_back(header.value());
    if (height == std::numeric_limits<std::uint64_t>::max()) {
      break;
    }
  }
  return headers;
}

std::optional<LightClientHeader>
LightClientService::latestFinalizedHeader(const NodeRuntime &runtime) {
  const std::uint64_t highest =
      runtime.finalizationRegistry().highestFinalizedHeight();
  return headerAt(runtime, highest);
}

std::string LightClientService::checkpointJson(const NodeRuntime &runtime) {
  const auto header = latestFinalizedHeader(runtime);
  if (!header.has_value()) {
    return jsonError("No finalized light-client checkpoint is available.");
  }

  std::string reason;
  bool verified = false;
  const crypto::ProtocolCryptoContext cryptoContext = cryptoContextFor(runtime);
  if (cryptoContext.isValid() &&
      runtime.validatorSetHistory().hasSet(header->height())) {
    verified = LightClientProtocolVerifier::verifyFinalizedHeader(
        *header, runtime.validatorSetHistory().setAt(header->height()),
        cryptoContext.policy(), cryptoContext.validatorSignatureProvider(),
        &reason);
  } else if (!cryptoContext.isValid()) {
    reason = "cryptographic verification unavailable (" +
             cryptoContext.rejectionReason() + ")";
  } else {
    reason = "no recorded validator set for checkpoint height " +
             std::to_string(header->height());
  }

  return "{\"checkpoint\":" + header->serializeJson() +
         ",\"verified\":" + (verified ? "true" : "false") +
         ",\"reason\":" + jsonString(reason) + "}";
}

std::string LightClientService::headerRangeJson(const NodeRuntime &runtime,
                                                std::uint64_t fromHeight,
                                                std::uint64_t maxHeaders) {
  const auto headers = headerRange(runtime, fromHeight, maxHeaders);
  if (headers.empty()) {
    return jsonError(
        "No finalized light-client headers are available for requested range.");
  }
  return headersJson(runtime, headers);
}

std::string LightClientService::accountProofJson(const NodeRuntime &runtime,
                                                 const std::string &address) {
  if (address.empty()) {
    return jsonError("Missing address.");
  }
  const auto header = latestFinalizedHeader(runtime);
  if (!header.has_value()) {
    return jsonError("No finalized checkpoint is available for account proof.");
  }

  const core::AccountStateView &view =
      runtime.cachedAccountStateAtTip(minimumFeeForAccountView(runtime));
  if (!view.hasAccount(address)) {
    return jsonError("Address not present in current account state: " +
                     address);
  }
  const core::MerkleProof proof =
      core::StateRootCalculator::accountInclusionProof(view, address);
  if (!proof.isValid()) {
    return jsonError("Failed to build account inclusion proof: " + address);
  }
  const std::optional<crypto::Hash256> accountRoot =
      core::StateRootCalculator::calculateAccountStateRoot(view);
  if (!accountRoot.has_value()) {
    return jsonError("Account state is invalid; no account root is available.");
  }
  const LightClientAccountProof bundle(
      *header, address, accountJson(view.accountOrDefault(address)),
      *accountRoot, proof);
  return bundle.serializeJson();
}

std::string
LightClientService::transactionProofJson(const NodeRuntime &runtime,
                                         const std::string &transactionId) {
  if (transactionId.empty()) {
    return jsonError("Missing transaction id.");
  }
  const std::optional<crypto::Hash256> requestedId =
      crypto::Hash256::fromHex(transactionId);
  if (!requestedId.has_value()) {
    return jsonError("Transaction id must be 64 lowercase hex characters.");
  }
  for (const auto &block : runtime.blockchain().blocks()) {
    for (std::size_t recordIndex = 0; recordIndex < block.records().size();
         ++recordIndex) {
      const auto &record = block.records()[recordIndex];
      if (record.id() != *requestedId &&
          record.sourceTransactionId() != *requestedId) {
        continue;
      }
      const auto header = headerAt(runtime, block.index());
      if (!header.has_value()) {
        return jsonError("Transaction block is not finalized or lacks a QC.");
      }
      std::vector<std::string> payloads;
      payloads.reserve(block.records().size());
      for (const auto &candidate : block.records()) {
        payloads.push_back(candidate.serialize());
      }
      const core::MerkleProof proof =
          buildOrderedMerkleProof(payloads, recordIndex);
      if (!proof.isValid()) {
        return jsonError("Failed to build transaction inclusion proof.");
      }
      const LightClientTransactionProof bundle(
          *header, *requestedId, recordJson(record),
          block.recordsRoot(), proof, recordIndex, record.serialize());
      return bundle.serializeJson();
    }
  }
  return jsonError("Transaction not found: " + transactionId);
}

} // namespace nodo::node
