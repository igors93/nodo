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
      << ",\"sourceId\":" << jsonString(record.sourceId().toHex()) << ",\"type\":"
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
  return utils::Amount::fromRawUnits(safeMinimumFeeRaw(runtime)).signedRawUnits();
}

std::optional<LightClientHeader>
buildHeader(const config::GenesisConfig &genesis,
            const consensus::BlockFinalizationRegistry &finality,
            const core::Block &block) {
  const auto record = finality.findRecordForHeight(block.index());
  if (!record || !record->matchesBlock(block) || !record->isStructurallyValid()) {
    return std::nullopt;
  }
  // Structural validation requires a nonzero validator root. Always bind
  // the proof to this certificate's set, including across epoch boundaries.
  const auto &network = genesis.networkParameters();
  const auto &certificate = record->quorumCertificate();
  return LightClientHeader(
      network.networkName(), network.chainId(), genesis.deterministicId(),
      block.index(), block.hash(), block.previousHash(), block.stateRoot(),
      block.receiptsRoot(), block.timestamp(), block.header().encode(),
      certificate.validatorSetRoot(), record->encode(), certificate.encode());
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

} // namespace

FinalizedHistoryView::FinalizedHistoryView(const NodeRuntime &runtime)
    : chain(runtime.blockchain()), finality(runtime.finalizationRegistry()),
      genesis(runtime.config().genesisConfig()) {}

bool FinalizedHistoryView::contains(std::uint64_t height) const {
  if (!chain.isBlockAvailable(height)) return false;
  // A shared store can advance after capture. Fence each lookup with the
  // captured tip, excluding any staged suffix and the checkpoint itself.
  return height <= finality.highestFinalizedHeight() &&
         (!chain.isDiskBacked() ||
          chain.tipHeight() - height >= chain.uncommittedBlockCount());
}

std::optional<LightClientHeader>
LightClientService::headerAt(const NodeRuntime &runtime, std::uint64_t height) {
  const auto block = runtime.blockchain().blockByHeight(height);
  if (!block) return std::nullopt;
  return buildHeader(runtime.config().genesisConfig(),
                     runtime.finalizationRegistry(), *block);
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
  if (header->height() != runtime.blockchain().tipHeight()) {
    return jsonError("Account state at the tip is not finalized.");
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
  return transactionProofJson(FinalizedHistoryView(runtime), transactionId);
}

std::string LightClientService::transactionProofJson(
    const FinalizedHistoryView &history, const std::string &transactionId) {
  if (transactionId.empty()) {
    return jsonError("Missing transaction id.");
  }
  const std::optional<crypto::Hash256> requestedId =
      crypto::Hash256::fromHex(transactionId);
  if (!requestedId.has_value()) {
    return jsonError("Transaction id must be 64 lowercase hex characters.");
  }
  // The general ledger endpoint also matches source object IDs. Inclusion
  // proofs only accept the record ID or its originating transaction ID.
  const auto found = history.chain.recordById(*requestedId, false);
  if (!found || !history.contains(found->height)) {
    return jsonError("Transaction not found: " + transactionId);
  }
  return proofForRecord(history, *requestedId, *found);
}

std::string LightClientService::proofForRecord(
    const FinalizedHistoryView &history, const crypto::Hash256 &requestedId,
    const core::LocatedRecord &found) {
  const auto &block = *found.block;
  if (!history.contains(found.height) || block.index() != found.height ||
      !core::matchesRecordId(found.record(), requestedId, false)) {
    return jsonError("Transaction record does not match the finalized view.");
  }
  const auto header = buildHeader(history.genesis, history.finality, block);
  if (!header) {
    return jsonError("Transaction block is not finalized or lacks a QC.");
  }
  std::vector<std::string> payloads;
  payloads.reserve(block.records().size());
  for (const auto &candidate : block.records()) {
    payloads.push_back(candidate.encode());
  }
  const auto proof = core::MerkleTree::prove(core::MerkleKind::RECORD, payloads,
                                             found.index);
  if (!proof.isValid()) {
    return jsonError("Failed to build transaction inclusion proof.");
  }
  const LightClientTransactionProof bundle(
      *header, requestedId, recordJson(found.record()), block.recordsRoot(),
      proof, found.index, payloads.at(found.index));
  return bundle.serializeJson();
}

} // namespace nodo::node
