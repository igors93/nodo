#include "utils/Logger.hpp"
#include "node/NodeRpcServer.hpp"
#include "node/GovernancePresentation.hpp"

#include "node/HealthCheckService.hpp"
#include "node/AuthenticatedReplayBase.hpp"
#include "node/NodeMetrics.hpp"
#include "node/PrometheusExporter.hpp"
#include "node/RpcTransactionSubmission.hpp"

#include "core/BlockCapacity.hpp"
#include "core/LedgerRecord.hpp"
#include "core/StateRootCalculator.hpp"
#include "core/Transaction.hpp"
#include "core/ValidatorRegistry.hpp"
#include "crypto/Address.hpp"
#include "crypto/CryptoAlgorithm.hpp"
#include "crypto/CryptoPolicy.hpp"
#include "crypto/ProtocolCryptoContext.hpp"
#include "crypto/PublicKey.hpp"
#include "crypto/SignatureBundle.hpp"
#include "mempool/Mempool.hpp"
#include "archive/ArchivalScoreLedger.hpp"
#include "config/HistoryParameters.hpp"
#include "node/LightClientService.hpp"
#include "node/NodeDataDirectory.hpp"
#include "node/history/HistoryPruningEngine.hpp"
#include "node/history/HistoryStore.hpp"
#include "node/history/RetainedHistory.hpp"
#include "node/history/StorageStatus.hpp"
#include "node/PersistentMempoolStore.hpp"
#include "node/RuntimeAccountStateBuilder.hpp"
#include "node/TransactionAdmissionValidator.hpp"
#include "node/WebSocketFrameCodec.hpp"
#include "p2p/EncryptedPeerTransport.hpp"
#include "serialization/KeyValueFileCodec.hpp"
#include "utils/Amount.hpp"
#include "utils/JsonText.hpp"

#include <asio.hpp>
#include <openssl/evp.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <filesystem>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace nodo::node {

namespace {

using utils::jsonString;

const std::string kRpcSubmitSchemaId = "NODO_RPC_TRANSACTION_SUBMISSION_V2";
const std::set<std::string> kRpcSubmitFields = {"transaction"};

bool parseUint64Strict(const std::string &value, std::uint64_t &out) {
  if (value.empty()) {
    return false;
  }

  for (const char c : value) {
    if (c < '0' || c > '9') {
      return false;
    }
  }

  try {
    std::size_t parsedCharacters = 0;
    const unsigned long long parsed = std::stoull(value, &parsedCharacters);
    if (parsedCharacters != value.size()) {
      return false;
    }
    out = static_cast<std::uint64_t>(parsed);
    return true;
  } catch (...) {
    return false;
  }
}

std::string blockJson(const core::Block &block) {
  std::ostringstream oss;
  oss << "{"
      << "\"height\":" << block.index()
      << ",\"hash\":" << jsonString(block.hash().toHex())
      << ",\"previousHash\":" << jsonString(block.parent().toText())
      << ",\"baseFeePerUnit\":" << block.baseFeePerUnit()
      << ",\"resourceUnits\":" << block.resourceUnits()
      << ",\"timestamp\":" << block.timestamp()
      << ",\"recordCount\":" << block.records().size() << "}";
  return oss.str();
}

// Existing clients expect a result containing "error" for a lookup miss.
// Classify misses without converting an index exception into a negative hit.
std::string historyError(HistoryLookupStatus status, const std::string &missing) {
  switch (status) {
  case HistoryLookupStatus::PRUNED:
    return R"({"status":"PRUNED","error":"History pruned from the local query window."})";
  case HistoryLookupStatus::UNAVAILABLE:
    return R"({"status":"UNAVAILABLE","error":"History unavailable at this node."})";
  case HistoryLookupStatus::NOT_FOUND:
    return R"({"status":"NOT_FOUND","error":)" + jsonString(missing) + "}";
  case HistoryLookupStatus::FOUND:
    break;
  }
  throw std::logic_error("History lookup returned an inconsistent result.");
}

void writeChainHeights(std::ostream &out, const NodeRuntime &runtime,
                       const RetainedHistory &history) {
  const auto &chain = runtime.blockchain();
  const auto finalized = runtime.finalizationRegistry().highestFinalizedHeight();
  const auto finalizedHash = chain.hashAtHeight(finalized);
  const auto firstAvailable = chain.firstAvailableBlockHeight();
  out << "\"height\":" << (chain.empty() ? 0 : chain.tipHeight())
      << ",\"finalizedHeight\":" << finalized
      << ",\"finalizedHash\":"
      << (finalizedHash ? jsonString(finalizedHash->toHex()) : "null")
      << ",\"baseHeight\":" << chain.baseHeight()
      << ",\"baseHash\":"
      << (chain.empty() ? "null" : jsonString(chain.baseHash().toHex()))
      << ",\"snapshotBase\":" << (chain.hasSnapshotBase() ? "true" : "false")
      << ",\"authenticatedCheckpointHeight\":"
      << (chain.replayBase() ? std::to_string(chain.baseHeight()) : "null")
      << ",\"firstAvailableBlockHeight\":"
      << (firstAvailable ? std::to_string(*firstAvailable) : "null")
      << ",\"storageMode\":" << jsonString(nodeStorageModeToString(history.mode()))
      << ",\"firstRetainedHeight\":" << history.firstRetainedHeight()
      << ",\"latestHash\":"
      << jsonString(chain.empty() ? std::string() : chain.tipHash().toHex());
}

// Expose machine-readable fields independently of the localized detail.
void writeGovernanceFields(std::ostream &out,
                           const GovernancePresentation::Snapshot &snapshot) {
  const auto &payload = snapshot.payload;
  out << ",\"outcomeCode\":" << static_cast<unsigned>(snapshot.outcome)
      << ",\"decidedAtHeight\":" << snapshot.decidedAtHeight
      << ",\"executedAtHeight\":" << snapshot.executedAtHeight
      << ",\"executedAt\":" << snapshot.executedAt
      << ",\"proposalType\":" << jsonString(core::governanceProposalTypeToString(payload.type()));
  switch (payload.type()) {
  case core::GovernanceProposalType::PARAMETER_CHANGE:
    out << ",\"parameterTag\":" << static_cast<unsigned>(payload.target())
        << ",\"parameterValue\":" << payload.value()
        << ",\"parameterEffectiveHeight\":" << payload.parameterEffectiveHeight();
    break;
  case core::GovernanceProposalType::TREASURY_SPEND:
    out << ",\"treasuryRecipient\":" << jsonString(payload.treasuryRecipient())
        << ",\"treasuryAmountRaw\":" << payload.treasuryAmountRaw()
        << ",\"treasuryExecutableAtHeight\":" << snapshot.treasuryExecutableAtHeight;
    break;
  case core::GovernanceProposalType::TEXT:
    out << ",\"motionId\":" << jsonString(payload.motionId().toHex());
    break;
  }
}

// Keep the legacy economic fields intact. A rotated or penalized key can
// still hold a vote in the frozen set after it leaves the active registry.
void writeVotingSet(std::ostream &out, const NodeRuntime &runtime,
                    const std::string *validator = nullptr) {
  const auto &chain = runtime.blockchain();
  const auto height = chain.nextHeight();
  const auto selected = runtime.validatorSetHistory().setAt(height);
  out << ",\"height\":" << chain.tipHeight()
      << ",\"blockHash\":" << jsonString(chain.tipHash().toHex())
      << ",\"votingSet\":{\"height\":" << height;
  if (validator) {
    // Use the requested signing key directly. Resolving both keys to the
    // current staking address would report the same weight twice.
    out << ",\"consensusWeight\":" << selected.consensusWeightFor(*validator);
  } else {
    out << ",\"validatorSetRoot\":" << jsonString(selected.validatorSetRoot().toHex())
        << ",\"totalConsensusWeight\":" << selected.totalConsensusWeight()
        << ",\"members\":[";
    bool first = true;
    for (const auto &address : selected.eligibleValidatorAddresses()) {
      if (!first) out << ",";
      first = false;
      out << "{\"address\":" << jsonString(address)
          << ",\"consensusWeight\":" << selected.consensusWeightFor(address) << "}";
    }
    out << "]";
  }
  out << "}";
}

std::string jsonStakePosition(const StakePositionView &position) {
  std::ostringstream oss;
  oss << "{"
      << "\"positionId\":" << jsonString(position.positionId.toHex())
      << ",\"ownerAddress\":" << jsonString(position.ownerAddress)
      << ",\"validatorAddress\":" << jsonString(position.validatorAddress)
      << ",\"status\":"
      << jsonString(stakePositionStatusToString(position.status))
      << ",\"activeRawUnits\":" << position.activeAmount.rawUnits()
      << ",\"pendingActivationRawUnits\":"
      << position.pendingActivationAmount.rawUnits()
      << ",\"pendingUnbondingRawUnits\":"
      << position.pendingUnbondingAmount.rawUnits()
      << ",\"withdrawnRawUnits\":" << position.withdrawnAmount.rawUnits()
      << ",\"slashedRawUnits\":" << position.slashedAmount.rawUnits()
      << ",\"rewardsPendingRawUnits\":" << position.rewardsPending.rawUnits()
      << ",\"lockHeight\":" << position.lockHeight
      << ",\"activationHeight\":" << position.activationHeight
      << ",\"unbondingStartHeight\":" << position.unbondingStartHeight
      << ",\"withdrawableHeight\":" << position.withdrawableHeight
      << ",\"unbondingStartTime\":" << position.unbondingStartTime
      << ",\"withdrawableTime\":" << position.withdrawableTime << "}";
  return oss.str();
}

} // namespace

core::Transaction parseSignedTransactionSubmission(const std::string &body) {
  const serialization::KeyValueFileDocument fields =
      serialization::KeyValueFileCodec::parse(body, kRpcSubmitSchemaId);

  fields.requireOnlyFields(kRpcSubmitFields);

  // The envelope is text: it carries the hex of the canonical transaction.
  return core::Transaction::decode(fields.requireBytes("transaction"));
}

// ---------------------------------------------------------------------------
// Route handlers
// ---------------------------------------------------------------------------

std::string NodeRpcServer::handleStatus() const {
  const auto pinned = readView();
  const auto &peers = pinned->peers;
  const auto &mempool = pinned->pool;
  const auto round = pinned->round;
  const bool running = pinned->status == NodeRuntimeStatus::RUNNING;
  const auto authenticatedSessionCount = pinned->sessions;

  std::ostringstream oss;
  oss << "{";
  writeChainHeights(oss, *pinned->finalized, *pinned->history);
  oss << ",\"stateRoot\":" << jsonString(pinned->stateRoot.toHex());
  oss << ",\"round\":" << round
      << ",\"peerCount\":" << peers.size()
      << ",\"authenticatedPeerCount\":" << authenticatedSessionCount
      << ",\"encryptedSessionCount\":" << authenticatedSessionCount
      << ",\"mempoolSize\":" << mempool.size()
      << ",\"certifiedBlockAlarm\":" << (pinned->certifiedBlockAlarm ? "true" : "false")
      << ",\"running\":" << (running ? "true" : "false") << "}";
  return oss.str();
}

std::string NodeRpcServer::handleBlock(const std::string &heightStr) const {
  std::uint64_t height = 0;
  if (!parseUint64Strict(heightStr, height)) {
    return jsonError("Invalid height: " + heightStr);
  }

  const auto pinned = readView();
  const auto block = pinned->history->blockByHeight(height);
  if (block.value) return blockJson(*block.value);
  return historyError(block.status, "Block not found at height " + heightStr);
}

std::string
NodeRpcServer::handleBlockByHash(const std::string &blockHash) const {
  if (blockHash.empty()) {
    return jsonError("Missing block hash");
  }
  const std::optional<crypto::Hash256> requestedHash =
      crypto::Hash256::fromHex(blockHash);
  if (!requestedHash.has_value()) {
    return jsonError("Block hash must be 64 lowercase hex characters.");
  }

  const auto pinned = readView();
  const auto block = pinned->history->blockByHash(*requestedHash);
  if (block.value) return blockJson(*block.value);
  return historyError(block.status, "Block not found for hash " + blockHash);
}

std::string NodeRpcServer::handleTx(const std::string &txId) const {
  // Records match by their own ID, by the transaction that caused them, or by
  // the object they were made from (evidence, economic records).
  const std::optional<crypto::Hash256> requestedId =
      crypto::Hash256::fromHex(txId);
  if (!requestedId.has_value()) {
    return jsonError("Transaction id must be 64 lowercase hex characters.");
  }
  const auto pinned = readView();
  const auto found = pinned->history->recordById(*requestedId);
  if (!found.value) return historyError(found.status, "Transaction not found: " + txId);
  const auto &record = found.value->record();
  std::ostringstream oss;
  oss << "{"
      << "\"id\":" << jsonString(record.id().toHex())
      << ",\"sourceId\":" << jsonString(record.sourceId().toHex())
      << ",\"type\":" << jsonString(core::ledgerRecordTypeToString(record.type()))
      << ",\"blockHeight\":" << found.value->height
      << ",\"timestamp\":" << record.timestamp() << "}";
  return oss.str();
}

std::string NodeRpcServer::handleAccount(const std::string &address) const {
  const auto pinned = readView();
  const std::uint64_t minimumFeeRaw = pinned->finalized->effectiveMinimumFeeRawUnits();
  if (minimumFeeRaw > utils::Amount::MAX_RAW_UNITS) {
    return jsonError("Network minimum fee exceeds supported range.");
  }
  const core::AccountState account =
      pinned->finalized->cachedAccountStateAtTip(static_cast<std::int64_t>(minimumFeeRaw))
          .accountOrDefault(address);

  std::ostringstream oss;
  oss << "{"
      << "\"height\":" << pinned->finalized->blockchain().tipHeight()
      << ",\"blockHash\":" << jsonString(pinned->finalized->blockchain().tipHash().toHex())
      << ",\"stateRoot\":" << jsonString(pinned->stateRoot.toHex())
      << ",\"address\":" << jsonString(address)
      << ",\"balance\":" << account.balance().rawUnits()
      << ",\"nonce\":" << account.nonce() << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleAccountProof(const std::string &address) const {
  const auto pinned = readView();
  const std::uint64_t minimumFeeRaw = pinned->finalized->effectiveMinimumFeeRawUnits();
  if (minimumFeeRaw > utils::Amount::MAX_RAW_UNITS) {
    return jsonError("Network minimum fee exceeds supported range.");
  }
  const core::AccountStateView &view = pinned->finalized->cachedAccountStateAtTip(
      static_cast<std::int64_t>(minimumFeeRaw));

  if (!view.hasAccount(address)) {
    return jsonError("Address not present in current account state: " +
                     address);
  }

  const core::MerkleProof proof =
      core::StateRootCalculator::accountInclusionProof(view, address);
  if (!proof.isValid()) {
    return jsonError("Failed to build inclusion proof for address: " + address);
  }

  std::ostringstream oss;
  oss << "{"
      << "\"height\":" << pinned->finalized->blockchain().tipHeight()
      << ",\"blockHash\":" << jsonString(pinned->finalized->blockchain().tipHash().toHex())
      << ",\"stateRoot\":" << jsonString(pinned->stateRoot.toHex())
      << ",\"address\":" << jsonString(address)
      << ",\"accountStateRoot\":" << jsonString(proof.reconstructRoot().toHex())
      << ",\"leafHash\":" << jsonString(proof.leafHash().toHex())
      << ",\"path\":[";
  const auto &steps = proof.steps();
  for (std::size_t i = 0; i < steps.size(); ++i) {
    if (i > 0)
      oss << ",";
    oss << "{\"siblingHash\":" << jsonString(steps[i].siblingHash.toHex())
        << ",\"siblingIsLeft\":" << (steps[i].siblingIsLeft ? "true" : "false")
        << "}";
  }
  oss << "]}";
  return oss.str();
}

std::string NodeRpcServer::handleValidators() const {
  const auto pinned = readView();
  const std::vector<std::string> addresses =
      pinned->finalized->validatorRegistry().activeValidatorAddresses();

  std::ostringstream oss;
  oss << "{\"validators\":[";
  for (std::size_t i = 0; i < addresses.size(); ++i) {
    if (i > 0)
      oss << ",";
    oss << jsonString(addresses[i]);
  }
  oss << "],\"count\":" << addresses.size() << ",\"totalConsensusWeight\":"
      << pinned->finalized->validatorRegistry().totalConsensusWeight()
      << ",\"validatorSetRoot\":"
      << jsonString(pinned->finalized->validatorRegistry().validatorSetRoot().toHex())
      << ",\"validatorDetails\":[";
  for (std::size_t i = 0; i < addresses.size(); ++i) {
    if (i > 0)
      oss << ",";
    const core::ValidatorRegistryEntry *entry =
        pinned->finalized->validatorRegistry().entryForAddress(addresses[i]);
    oss << "{"
        << "\"address\":" << jsonString(addresses[i]) << ",\"status\":"
        << jsonString(
               entry == nullptr
                   ? "UNKNOWN"
                   : core::validatorRegistrationStatusToString(entry->status()))
        << ",\"eligible\":"
        << (entry != nullptr && entry->eligibleForConsensus() ? "true"
                                                              : "false")
        << ",\"stakeRawUnits\":"
        << (entry == nullptr ? 0 : entry->stakeAmount())
        << ",\"consensusWeight\":"
        << pinned->finalized->validatorRegistry().consensusWeightFor(addresses[i])
        << "}";
  }
  oss << "]";
  writeVotingSet(oss, *pinned->finalized);
  oss << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleStakeStatus(const std::string &validatorAddress) const {
  const auto pinned = readView();
  const auto account =
      pinned->finalized->stakingRegistry().accountOrDefault(validatorAddress);
  const core::ValidatorRegistryEntry *entry =
      pinned->finalized->validatorRegistry().entryForAddress(validatorAddress);
  std::ostringstream oss;
  oss << "{"
      << "\"validatorAddress\":" << jsonString(validatorAddress)
      << ",\"registered\":" << (entry == nullptr ? "false" : "true")
      << ",\"validatorStatus\":"
      << jsonString(
             entry == nullptr
                 ? "UNKNOWN"
                 : core::validatorRegistrationStatusToString(entry->status()))
      << ",\"bondedRawUnits\":" << account.bondedAmount().rawUnits()
      << ",\"activeRawUnits\":"
      << pinned->finalized->stakingRegistry().activeStakeFor(validatorAddress).rawUnits()
      << ",\"slashedRawUnits\":" << account.slashedAmount().rawUnits()
      << ",\"jailed\":" << (account.jailed() ? "true" : "false")
      << ",\"tombstoned\":" << (account.tombstoned() ? "true" : "false")
      << ",\"consensusWeight\":"
      << pinned->finalized->validatorRegistry().consensusWeightFor(validatorAddress);
  writeVotingSet(oss, *pinned->finalized, &validatorAddress);
  oss << ",\"positions\":[";
  bool first = true;
  for (const auto &position : pinned->finalized->stakingRegistry().positions()) {
    if (position.validatorAddress != validatorAddress)
      continue;
    if (!first)
      oss << ",";
    oss << jsonStakePosition(position);
    first = false;
  }
  oss << "]}";
  return oss.str();
}

std::string
NodeRpcServer::handleStakePositions(const std::string &ownerAddress) const {
  const auto pinned = readView();
  const std::vector<StakePositionView> positions =
      ownerAddress.empty()
          ? pinned->finalized->stakingRegistry().positions()
          : pinned->finalized->stakingRegistry().positionsForOwner(ownerAddress);
  std::ostringstream oss;
  oss << "{\"ownerAddress\":" << jsonString(ownerAddress) << ",\"positions\":[";
  for (std::size_t i = 0; i < positions.size(); ++i) {
    if (i > 0)
      oss << ",";
    oss << jsonStakePosition(positions[i]);
  }
  oss << "],\"count\":" << positions.size() << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleStakePosition(const std::string &positionId) const {
  const auto pinned = readView();
  const std::optional<crypto::Hash256> requestedId =
      crypto::Hash256::fromHex(positionId);
  for (const auto &position : pinned->finalized->stakingRegistry().positions()) {
    if (position.positionId == requestedId) {
      return jsonStakePosition(position);
    }
  }
  return jsonError("Stake position not found: " + positionId);
}

std::string NodeRpcServer::handleStakePendingUnbonding(
    const std::string &validatorAddress) const {
  const auto pinned = readView();
  std::ostringstream oss;
  oss << "{\"validatorAddress\":" << jsonString(validatorAddress)
      << ",\"pendingUnbonding\":[";
  bool first = true;
  utils::Amount total;
  for (const auto &position : pinned->finalized->stakingRegistry().positions()) {
    if (position.validatorAddress != validatorAddress ||
        !position.pendingUnbondingAmount.isPositive()) {
      continue;
    }
    if (!first)
      oss << ",";
    oss << jsonStakePosition(position);
    total = total + position.pendingUnbondingAmount;
    first = false;
  }
  oss << "],\"totalPendingUnbondingRawUnits\":" << total.rawUnits() << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleStakeValidator(const std::string &validatorAddress) const {
  return handleStakeStatus(validatorAddress);
}

std::string NodeRpcServer::handleStakeAudit() const {
  const auto pinned = readView();
  std::ostringstream oss;
  oss << "{"
      << "\"valid\":"
      << (pinned->finalized->stakingRegistry().isValid() ? "true" : "false")
      << ",\"accountCount\":" << pinned->finalized->stakingRegistry().accounts().size()
      << ",\"positionCount\":" << pinned->finalized->stakingRegistry().positions().size()
      << ",\"lifecycleRecordCount\":"
      << pinned->finalized->stakingRegistry().lifecycleRecords().size() << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleStakeMutationInfo(const std::string &operation) const {
  std::string transactionType = "STAKE_DEPOSIT";
  if (operation == "topUp" || operation == "top-up")
    transactionType = "STAKE_TOP_UP";
  if (operation == "unlock")
    transactionType = "STAKE_UNLOCK";
  if (operation == "withdraw")
    transactionType = "STAKE_WITHDRAW";
  std::ostringstream oss;
  oss << "{"
      << "\"operation\":" << jsonString(operation)
      << ",\"requiresSignedTransaction\":true"
      << ",\"transactionType\":" << jsonString(transactionType)
      << ",\"submitEndpoint\":\"/submit\""
      << "}";
  return oss.str();
}

std::string NodeRpcServer::handlePeers() const {
  const auto pinned = readView();
  const auto &peers = pinned->peers;

  std::ostringstream oss;
  oss << "{\"peers\":[";
  for (std::size_t i = 0; i < peers.size(); ++i) {
    if (i > 0)
      oss << ",";
    oss << "{"
        << "\"peerId\":" << jsonString(peers[i].peerId())
        << ",\"endpoint\":" << jsonString(peers[i].endpoint())
        << ",\"latestKnownHeight\":" << peers[i].latestKnownHeight() << "}";
  }
  oss << "],\"count\":" << peers.size() << "}";
  return oss.str();
}

std::string NodeRpcServer::handleMempool() const {
  const auto pinned = readView();
  const auto &pool = pinned->pool;
  const auto pending = pool.transactionsForBlock(20);

  std::ostringstream oss;
  oss << "{\"size\":" << pool.size() << ",\"transactions\":[";
  for (std::size_t i = 0; i < pending.size(); ++i) {
    if (i > 0)
      oss << ",";
    const auto &tx = pending[i];
    oss << "{"
        << "\"id\":" << jsonString(tx.id().toHex())
        << ",\"from\":" << jsonString(tx.fromAddress())
        << ",\"to\":" << jsonString(tx.toAddress())
        << ",\"amount\":" << tx.amount().rawUnits()
        << ",\"fee\":" << tx.fee().rawUnits()
        << ",\"resourceUnits\":" << pool.entry(tx.id())->units() << "}";
  }
  oss << "]}";
  return oss.str();
}

std::string NodeRpcServer::handleEstimateFee(const std::string &urgency,
                                             const std::string &txEnvelope) const {
  const auto pinned = readView();
  const auto &parent = *pinned->finalized;
  const auto base = parent.effectiveMinimumFeeRawUnits();
  const auto price = parent.nextBaseFeePerUnit();
  std::uint64_t multiplier = 1;
  if (urgency == "MEDIUM" || urgency == "medium") {
    multiplier = 2;
  } else if (urgency == "HIGH" || urgency == "high") {
    multiplier = 4;
  } else if (!urgency.empty() && urgency != "LOW" && urgency != "low") {
    return jsonError("Invalid fee urgency: " + urgency);
  }

  // Without a concrete transaction only an upper bound is safe. Never
  // accept a caller-supplied work count or assume a fixed transfer shape.
  auto params = core::BlockCapacity::limits;
  params.feeBase = base;
  auto units = params.maxTxUnits;
  if (!txEnvelope.empty()) {
    try {
      const auto tx = parseSignedTransactionSubmission(txEnvelope);
      const auto measured = core::BlockCapacity::estimate(tx);
      if (!tx.hasSignatureBundle() || !measured ||
          tx.chainId() != parent.config().genesisConfig().networkParameters().chainId()) {
        return jsonError("Expected a signed, metered transaction for this chain.");
      }
      units = *measured;
    } catch (const std::exception &error) {
      return jsonError(std::string("Invalid transaction for fee estimation: ") + error.what());
    }
  }
  const auto minimum = price ? economics::V1ResourceFee::minimumFee(params, price, units)
                             : std::optional<std::uint64_t>{base};
  if (!minimum || *minimum > utils::Amount::MAX_RAW_UNITS / multiplier)
    return jsonError("Quoted fee is outside the monetary range.");

  std::ostringstream oss;
  oss << "{"
      << "\"urgency\":" << jsonString(urgency.empty() ? "LOW" : urgency)
      << ",\"height\":" << parent.blockchain().nextHeight()
      << ",\"parentHash\":" << jsonString(parent.blockchain().tipHash().toHex())
      << ",\"feeBaseRawUnits\":" << base
      << ",\"baseFeePerUnit\":" << price
      << ",\"resourceUnits\":" << units
      << ",\"upperBound\":" << (txEnvelope.empty() ? "true" : "false")
      << ",\"minimumFeeRawUnits\":" << *minimum
      << ",\"estimatedFeeRawUnits\":" << *minimum * multiplier << "}";
  return oss.str();
}

std::string NodeRpcServer::handleChainInfo() const {
  const auto pinned = readView();
  const config::GenesisConfig &genesis = pinned->finalized->config().genesisConfig();
  const config::NetworkParameters &network = genesis.networkParameters();

  std::ostringstream oss;
  oss << "{"
      << "\"networkName\":" << jsonString(network.networkName())
      << ",\"chainId\":" << jsonString(network.chainId())
      << ",\"genesisConfigId\":" << jsonString(genesis.deterministicId().toHex())
      << ",";
  writeChainHeights(oss, *pinned->finalized, *pinned->history);
  oss << ",\"stateRoot\":" << jsonString(pinned->stateRoot.toHex());
  oss << ",\"minimumFeeRawUnits\":" << pinned->finalized->effectiveMinimumFeeRawUnits()
      << ",\"nextBaseFeePerUnit\":" << pinned->finalized->nextBaseFeePerUnit()
      << ",\"validatorCount\":" << pinned->finalized->validatorRegistry().activeCount()
      << "}";
  return oss.str();
}

std::string NodeRpcServer::handleJsonRpcMethods() const {
  const std::vector<std::string> methods =
      m_jsonRpcDispatcher.registeredMethods();
  std::ostringstream oss;
  oss << "{\"methods\":[";
  for (std::size_t i = 0; i < methods.size(); ++i) {
    if (i > 0) {
      oss << ",";
    }
    oss << jsonString(methods[i]);
  }
  oss << "],\"count\":" << methods.size() << "}";
  return oss.str();
}

std::string NodeRpcServer::handleGovernanceStatus() const {
  const auto pinned = readView();
  const GovernanceExecutor &governance = pinned->finalized->governanceExecutor();
  const auto &chain = pinned->finalized->blockchain();
  std::ostringstream oss;
  oss << "{"
      << "\"activeProposalCount\":" << governance.activeProposalCount()
      << ",\"approvedProposalCount\":" << governance.approvedProposalCount()
      << ",\"executableProposalCount\":"
      << (chain.empty() || chain.tipHeight() == std::numeric_limits<std::uint64_t>::max()
              ? 0
              : governance.executableProposalCount(chain.nextHeight()))
      << ",\"executedProposalCount\":" << governance.executedProposalCount()
      << ",\"effectiveMinimumFeeRawUnits\":"
      << pinned->finalized->effectiveMinimumFeeRawUnits() << "}";
  return oss.str();
}

std::string NodeRpcServer::handleGovernanceProposals() const {
  const auto pinned = readView();
  const std::vector<crypto::Hash256> ids =
      pinned->finalized->governanceExecutor().proposalIds();
  std::ostringstream oss;
  oss << "{\"proposals\":[";
  for (std::size_t i = 0; i < ids.size(); ++i) {
    if (i > 0)
      oss << ",";
    oss << jsonString(ids[i].toHex());
  }
  oss << "],\"count\":" << ids.size() << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleGovernanceProposal(const std::string &proposalId) const {
  const auto pinned = readView();
  const GovernanceExecutor &governance = pinned->finalized->governanceExecutor();
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(proposalId);
  if (!id.has_value() || !governance.hasProposal(*id)) {
    return jsonError("Governance proposal not found: " + proposalId);
  }
  const auto snapshot = governance.proposalSnapshot(*id);
  std::ostringstream oss;
  oss << "{\"proposalId\":" << jsonString(proposalId);
  writeGovernanceFields(oss, snapshot);
  oss << ",\"detail\":" << jsonString(GovernancePresentation::proposal(snapshot))
      << ",\"status\":"
      << jsonString(governanceProposalStatusToString(snapshot.status))
      << ",\"votingStartHeight\":" << snapshot.votingStartHeight
      << ",\"votingEndHeight\":" << snapshot.votingEndHeight << ",\"approved\":"
      << (governance.proposalApproved(*id) ? "true" : "false")
      << ",\"executed\":"
      << (governance.hasBeenExecuted(*id) ? "true" : "false") << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleGovernanceVotes(const std::string &proposalId) const {
  const auto pinned = readView();
  const GovernanceExecutor &governance = pinned->finalized->governanceExecutor();
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(proposalId);
  if (!id.has_value() || !governance.hasProposal(*id)) {
    return jsonError("Governance proposal not found: " + proposalId);
  }
  std::ostringstream oss;
  oss << "{"
      << "\"proposalId\":" << jsonString(proposalId)
      << ",\"votes\":" << jsonString(GovernancePresentation::votes(governance.proposalSnapshot(*id)))
      << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleGovernanceTally(const std::string &proposalId) const {
  const auto pinned = readView();
  const GovernanceExecutor &governance = pinned->finalized->governanceExecutor();
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(proposalId);
  if (!id.has_value() || !governance.hasProposal(*id)) {
    return jsonError("Governance proposal not found: " + proposalId);
  }
  const GovernanceTallySnapshot tally = governance.tallyForProposal(*id);
  std::ostringstream oss;
  oss << "{"
      << "\"proposalId\":" << jsonString(proposalId)
      << ",\"yesWeight\":" << tally.yesWeight()
      << ",\"noWeight\":" << tally.noWeight()
      << ",\"abstainWeight\":" << tally.abstainWeight()
      << ",\"participatingWeight\":" << tally.participatingWeight()
      << ",\"totalEligibleWeight\":" << tally.totalEligibleWeight()
      << ",\"quorumMet\":" << (tally.quorumMet() ? "true" : "false")
      << ",\"approvalThresholdMet\":"
      << (tally.approvalThresholdMet() ? "true" : "false")
      << ",\"approved\":" << (tally.approved() ? "true" : "false") << "}";
  return oss.str();
}

std::string
NodeRpcServer::handleGovernanceDecision(const std::string &proposalId) const {
  return handleGovernanceProposal(proposalId);
}

std::string
NodeRpcServer::handleGovernanceExecution(const std::string &proposalId) const {
  const auto pinned = readView();
  const GovernanceExecutor &governance = pinned->finalized->governanceExecutor();
  const std::optional<crypto::Hash256> id = crypto::Hash256::fromHex(proposalId);
  if (!id.has_value() || !governance.hasProposal(*id)) {
    return jsonError("Governance proposal not found: " + proposalId);
  }
  const auto snapshot = governance.proposalSnapshot(*id);
  std::ostringstream oss;
  oss << "{\"proposalId\":" << jsonString(proposalId);
  writeGovernanceFields(oss, snapshot);
  oss << ",\"status\":" << jsonString(governanceProposalStatusToString(snapshot.status))
      << ",\"executed\":"
      << (governance.hasBeenExecuted(*id) ? "true" : "false")
      << ",\"detail\":"
      << jsonString(GovernancePresentation::execution(snapshot)) << "}";
  return oss.str();
}

std::string NodeRpcServer::handleSubmit(const std::string &body) {
  if (body.empty()) {
    return jsonError("Empty request body");
  }

  std::optional<core::Transaction> parsedTx;
  try {
    parsedTx = [&]() {
      if (body.rfind(kRpcSubmitSchemaId, 0) == 0) {
        return parseSignedTransactionSubmission(body);
      }

      throw std::invalid_argument("Unsupported submit payload schema.");
    }();
  } catch (const std::exception &e) {
    return jsonError(std::string("Invalid submit payload: ") + e.what());
  }

  const core::Transaction &tx = parsedTx.value();
  if (!tx.hasSignatureBundle()) {
    return jsonError("Failed to deserialize signed transaction");
  }

  // At most one worker can wait for the writer. Flooding submission routes
  // must not occupy every reader or queue many contenders ahead of consensus.
  std::unique_lock gate(m_submissionGate, std::try_to_lock);
  if (!gate) return jsonError("Transaction admission busy. Retry later.");
  std::unique_lock lock(m_runtimeMutex, std::defer_lock);
  if (m_limits.workerThreads == 1) {
    if (!lock.try_lock()) return jsonError("Transaction admission busy. Retry later.");
  } else {
    lock.lock();
  }
  const auto current = m_published.load(std::memory_order_acquire);
  if (!m_runtime.isRunning() || !current || m_runtime.blockchain().empty() ||
      current->status != NodeRuntimeStatus::RUNNING ||
      m_runtime.blockchain().tipHeight() != current->finalized->blockchain().tipHeight() ||
      m_runtime.blockchain().tipHash() != current->finalized->blockchain().tipHash()) {
    return jsonError("Transaction admission unavailable during recovery.");
  }
  const std::int64_t now =
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();

  const config::GenesisConfig &genesisConfig =
      m_runtime.config().genesisConfig();
  const config::NetworkParameters &networkParameters =
      genesisConfig.networkParameters();

  const crypto::ProtocolCryptoContext cryptoContext =
      crypto::ProtocolCryptoContext::fromNetworkName(
          networkParameters.networkName());

  if (!cryptoContext.isValid()) {
    return jsonError("Runtime crypto context is invalid: " +
                     cryptoContext.rejectionReason());
  }

  const auto minimumFee = m_runtime.effectiveMinimumFeeRawUnits();
  if (minimumFee > utils::Amount::MAX_RAW_UNITS) {
    return jsonError("Network minimum fee exceeds supported Amount range.");
  }

  const core::AccountStateView accountState = m_runtime.cachedAccountStateAtTip(
      static_cast<std::int64_t>(minimumFee));

  const TransactionAdmissionContext admissionContext(accountState, m_runtime);

  const TransactionAdmissionResult validation =
      TransactionAdmissionValidator::validateNetworkSubmission(
          tx, networkParameters, accountState, m_runtime.mempool(),
          cryptoContext.policy(), crypto::SecurityContext::USER_TRANSACTION,
          cryptoContext.userSignatureProvider(),
          minimumFee, &admissionContext);

  if (!validation.accepted()) {
    utils::log(utils::LogLevel::DEBUG, "NodeRpcServer") << "NodeRpcServer handleSubmit validation failed: "
              << validation.reason() << std::endl;
    return jsonError("Transaction rejected: " +
                     transactionAdmissionStatusToString(validation.status()) +
                     ": " + validation.reason());
  }

  std::string gossipPayload;
  if (m_gossip != nullptr) {
    const crypto::SignatureBundle &signatures = tx.signatureBundle();
    if (signatures.signatures().empty()) {
      return jsonError("Transaction signature bundle is empty.");
    }
    gossipPayload = PersistentMempoolStore::encodeForGossip(tx, now);
    if (gossipPayload.empty()) {
      return jsonError("Unable to build canonical transaction gossip payload.");
    }
  }

  const mempool::MempoolAdmissionResult result =
      m_runtime.mutableMempool().admitTransaction(
          tx, cryptoContext.policy(), crypto::SecurityContext::USER_TRANSACTION,
          now);

  if (result.success()) publishCommittedView(false);
  // Broadcast the same self-contained schema consumed by NodeDaemon peers.
  if (m_gossip != nullptr && result.success()) {
    m_gossip->broadcast(p2p::NetworkMessageType::TRANSACTION_GOSSIP,
                        gossipPayload, now);
  }

  if (result.success()) {
    m_eventBus->publish(NodeEventType::TX_ADMITTED,
                        m_runtime.blockchain().empty()
                            ? 0
                            : m_runtime.blockchain().tipHeight(),
                        m_runtime.blockchain().empty()
                            ? std::string()
                            : m_runtime.blockchain().tipHash().toHex(),
                        std::string("{\"txId\":") +
                            jsonString(result.transactionId().has_value()
                                           ? result.transactionId()->toHex()
                                           : std::string()) +
                            ",\"source\":\"json_rpc\"}",
                        now);
  } else if (!result.success()) {
    utils::log(utils::LogLevel::DEBUG, "NodeRpcServer") << "NodeRpcServer handleSubmit admitTransaction failed: "
              << result.reason() << std::endl;
  }

  lock.unlock();
  std::ostringstream oss;
  oss << "{"
      << "\"status\":"
      << jsonString(mempool::mempoolAdmissionStatusToString(result.status()))
      << ",\"txId\":"
      << jsonString(result.transactionId().has_value()
                        ? result.transactionId()->toHex()
                        : std::string())
      << ",\"reason\":" << jsonString(result.reason()) << "}";
  return oss.str();
}

std::string NodeRpcServer::handleLightCheckpoint() const {
  const auto pinned = readView();
  return LightClientService::checkpointJson(*pinned->finalized);
}

std::string
NodeRpcServer::handleLightHeaders(const std::string &fromHeight,
                                  const std::string &maxHeaders) const {
  const auto pinned = readView();
  std::uint64_t from = 0;
  if (!parseUint64Strict(fromHeight, from)) {
    return jsonError("Invalid fromHeight parameter.");
  }
  std::uint64_t maxH = 0;
  if (!parseUint64Strict(maxHeaders, maxH)) {
    return jsonError("Invalid maxHeaders parameter.");
  }
  return LightClientService::headerRangeJson(*pinned->finalized, from, maxH);
}

std::string
NodeRpcServer::handleLightAccountProof(const std::string &address) const {
  const auto pinned = readView();
  return LightClientService::accountProofJson(*pinned->finalized, address);
}

std::string
NodeRpcServer::handleLightTransactionProof(const std::string &txId) const {
  const auto requestedId = crypto::Hash256::fromHex(txId);
  if (!requestedId) return jsonError("Transaction id must be 64 lowercase hex characters.");
  const auto pinned = readView();
  const auto found = pinned->history->recordById(*requestedId, false);
  if (!found.value) return historyError(found.status, "Transaction not found: " + txId);
  return LightClientService::proofForRecord(FinalizedHistoryView(*pinned->finalized),
                                            *requestedId, *found.value);
}

std::string NodeRpcServer::handleEvents(const std::string &afterSequence,
                                        const std::string &type,
                                        const std::string &limit) const {
  std::uint64_t seq = 0;
  if (!afterSequence.empty() && !parseUint64Strict(afterSequence, seq)) {
    return jsonError("Invalid afterSequence parameter.");
  }
  std::uint64_t maxL = 100;
  if (!limit.empty() && !parseUint64Strict(limit, maxL)) {
    return jsonError("Invalid limit parameter.");
  }
  std::optional<NodeEventType> eventType;
  if (!type.empty()) {
    eventType = nodeEventTypeFromString(type);
    if (!eventType.has_value()) {
      return jsonError("Invalid event type parameter.");
    }
  }
  if (m_eventBus != nullptr) {
    return m_eventBus->recentJson(seq, static_cast<std::size_t>(maxL),
                                  eventType);
  }
  return jsonError("Event bus is not configured on this node.");
}

std::string NodeRpcServer::handleHealth() const {
  const auto pinned = readView();
  return HealthCheckService::evaluate(metricsFor(*pinned, false)).serializeJson();
}

std::string NodeRpcServer::handleMetrics() const {
  const auto pinned = readView();
  const auto metrics = metricsFor(*pinned, true);
  const auto health = HealthCheckService::evaluate(metrics);
  std::ostringstream oss;
  oss << "{"
      << "\"healthStatus\":" << jsonString(nodeHealthStatusToString(health.status()))
      << ",\"metrics\":" << metrics.serializeJson() << "}";
  return oss.str();
}

std::string NodeRpcServer::handlePrometheusMetrics() const {
  const auto pinned = readView();
  const auto metrics = metricsFor(*pinned, true);
  const auto health = HealthCheckService::evaluate(metrics);
  return PrometheusExporter::exportMetrics(metrics, health.status());
}

std::string NodeRpcServer::handleStorageStatus() const {
  const auto pinned = readView();
  if (m_dataDirectory == nullptr) {
    return jsonError("Data directory is not attached to this RPC server.");
  }
  if (!pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage is changing. Retry the query.");
  }
  const auto report = StorageStatusReport::collect(*m_dataDirectory);
  if (report.finalizedHeight != pinned->finalized->blockchain().tipHeight() ||
      report.latestCheckpointHeight > report.finalizedHeight ||
      !pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage changed during the query.");
  }
  return report.serializeJson();
}

std::string NodeRpcServer::handleCheckpoint(const std::string &height) const {
  const auto pinned = readView();
  if (m_dataDirectory == nullptr) {
    return jsonError("Data directory is not attached to this RPC server.");
  }
  if (!pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage is changing. Retry the query.");
  }
  const HistoryStore store(*m_dataDirectory);
  const auto base = pinned->finalized->blockchain().replayBase();
  std::uint64_t target = 0;
  if (height.empty()) {
    const std::vector<std::uint64_t> heights = store.checkpointHeights();
    if (heights.empty() && !base) {
      return historyError(HistoryLookupStatus::NOT_FOUND, "No checkpoint has been created yet.");
    }
    if (!heights.empty()) {
      target = heights.back();
    }
    if (base) {
      target = std::max(target, base->checkpoint().height());
    }
  } else if (!parseUint64Strict(height, target)) {
    return jsonError("height must be a decimal block height.");
  }
  try {
    // The pinned proof lives outside the rolling history archive.
    const auto &chain = pinned->finalized->blockchain();
    if (target > chain.tipHeight()) {
      return historyError(HistoryLookupStatus::NOT_FOUND, "Checkpoint is not finalized.");
    }
    if (target < chain.baseHeight()) {
      return historyError(HistoryLookupStatus::UNAVAILABLE, {});
    }
    const bool atBase = base && target == base->checkpoint().height();
    const HistoryStore selected(atBase
        ? NodeDataDirectoryConfig(m_dataDirectory->checkpointDirectoryPath(
              base->checkpoint().checkpointId()))
        : *m_dataDirectory);
    const auto checkpoint = selected.loadCheckpoint(target);
    if (!checkpoint) {
      return historyError(atBase ? HistoryLookupStatus::UNAVAILABLE : HistoryLookupStatus::NOT_FOUND,
                          "No checkpoint at height " + std::to_string(target) + ".");
    }
    if (atBase && checkpoint->encode() != base->checkpoint().encode()) {
      return jsonError("Stored checkpoint differs from the authenticated base.");
    }
    const auto &genesis = pinned->finalized->config().genesisConfig();
    const auto params = config::HistoryParameters::forNetwork(genesis.networkParameters().networkName());
    if (!FinalizedStateCheckpointVerifier::verifyIdentity(*checkpoint, genesis, params).isAccepted() ||
        (genesis.networkParameters().metered() && !checkpoint->fields().blockHeader) ||
        chain.hashAtHeight(target) != checkpoint->fields().blockHash) {
      return jsonError("Checkpoint does not match the committed RPC view.");
    }
    if (!atBase) {
      const auto record = pinned->finalized->finalizationRegistry().findRecordForHeight(target);
      if (!record || record->quorumCertificate().encode() != checkpoint->quorumCertificate().encode()) {
        return jsonError("Checkpoint does not match the retained finality certificate.");
      }
    }
    // A snapshot may be absent while its checkpoint remains verifiable.
    // Check one path and the committed removal log, never scan all snapshots
    // or allocate the snapshot payload just to advertise availability.
    const auto path = selected.snapshotPath(target);
    const auto status = std::filesystem::symlink_status(path);
    const bool snapshot = std::filesystem::is_regular_file(status);
    if (std::filesystem::exists(status) && !snapshot)
      return jsonError("Invalid checkpoint snapshot path.");
    if (snapshot) {
      const auto size = std::filesystem::file_size(path);
      if (!size || size > params.maxSnapshotBytes()) return jsonError("Invalid snapshot size.");
    }
    const bool pruned = !snapshot && !atBase &&
                        HistoryPruningEngine::snapshotPruned(*m_dataDirectory, target);
    if (!pinned->matchesStorage(*m_dataDirectory))
      return jsonError("Storage changed during the query.");
    const char *availability = snapshot ? "FOUND" : pruned ? "PRUNED" : "NOT_FOUND";
    return std::string("{\"checkpoint\":") + checkpoint->serializeJson() +
           ",\"snapshotAvailable\":" + (snapshot ? "true" : "false") +
           ",\"snapshotStatus\":" + jsonString(availability) + "}";
  } catch (const std::exception &error) {
    return jsonError(std::string("Stored checkpoint is unreadable: ") +
                     error.what());
  }
}

std::string NodeRpcServer::handlePruningStatus() const {
  const auto pinned = readView();
  if (m_dataDirectory == nullptr) {
    return jsonError("Data directory is not attached to this RPC server.");
  }
  if (!pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage is changing. Retry the query.");
  }
  PruningOptions options;
  options.mode = NodeStorageMode::ARCHIVE;
  std::string manifestJson = "null";
  try {
    if (const auto manifest = HistoryPruningEngine::loadManifest(*m_dataDirectory)) {
      options.mode = manifest->mode;
      options.retentionBlocks = manifest->retentionBlocks;
      options.retainedCheckpointSnapshots = manifest->retainedCheckpointSnapshots;
      manifestJson = manifest->serializeJson();
    }
  } catch (const std::exception &error) {
    return jsonError(std::string("Pruning manifest is corrupt: ") + error.what());
  }
  const PruningRunResult planned = HistoryPruningEngine::plan(
      *m_dataDirectory, pinned->finalized->config().genesisConfig(), options);
  const RetentionPlan &plan = planned.plan;
  if (plan.tipHeight != pinned->finalized->blockchain().tipHeight() ||
      !pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage changed during the query.");
  }
  std::ostringstream oss;
  oss << "{\"manifest\":" << manifestJson
      << ",\"status\":" << jsonString(pruningRunStatusToString(planned.status))
      << ",\"reason\":" << jsonString(planned.reason)
      << ",\"mode\":" << jsonString(nodeStorageModeToString(plan.mode))
      << ",\"firstRetainedHeight\":" << pinned->history->firstRetainedHeight()
      << ",\"tipHeight\":" << plan.tipHeight << ",\"baseCheckpointHeight\":"
      << (plan.baseCheckpointHeight ? std::to_string(*plan.baseCheckpointHeight)
                                    : std::string("null"))
      << ",\"blockBodyCandidateBelowHeight\":" << plan.blockBodyCandidateBelowHeight
      << ",\"blockBodySafeBelowHeight\":" << plan.blockBodySafeBelowHeight
      << ",\"blockBodyPruningAllowed\":"
      << (plan.blockBodyPruningAllowed ? "true" : "false")
      << ",\"blockBodyBlockers\":[";
  for (std::size_t index = 0; index < plan.blockBodyBlockers.size(); ++index) {
    oss << (index == 0 ? "" : ",") << jsonString(plan.blockBodyBlockers[index]);
  }
  oss << "],\"rules\":[";
  for (std::size_t index = 0; index < plan.rules.size(); ++index) {
    const RetentionRule &rule = plan.rules[index];
    oss << (index == 0 ? "" : ",") << "{\"category\":"
        << jsonString(retentionCategoryToString(rule.category))
        << ",\"permanent\":" << (rule.permanent ? "true" : "false")
        << ",\"pruneBelowHeight\":" << rule.pruneBelowHeight
        << ",\"rule\":" << jsonString(rule.rule) << "}";
  }
  oss << "],\"pendingRemovals\":" << planned.removedTargets.size() << "}";
  return oss.str();
}

std::string NodeRpcServer::handleArchiveStatus() const {
  const auto pinned = readView();
  if (m_dataDirectory == nullptr) {
    return jsonError("Data directory is not attached to this RPC server.");
  }
  if (!pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage is changing. Retry the query.");
  }
  const StorageStatusReport report = StorageStatusReport::collect(*m_dataDirectory);
  if (report.finalizedHeight != pinned->finalized->blockchain().tipHeight() ||
      !pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage changed during the query.");
  }
  try {
    const config::HistoryParameters parameters =
        config::HistoryParameters::forNetwork(report.networkName);
    std::ostringstream oss;
    oss << "{\"mode\":" << jsonString(report.mode)
        << ",\"segmentBlocks\":" << parameters.archiveSegmentBlocks()
        << ",\"pieceBytes\":" << parameters.archivePieceBytes()
        << ",\"sealedSegments\":" << report.archiveSegmentsSealed
        << ",\"committedSegments\":" << report.archiveSegments
        << ",\"historyBytes\":" << report.archiveBytes
        << ",\"replicationTarget\":" << parameters.archiveReplicationTarget()
        << ",\"rewardShareBasisPoints\":"
        << parameters.archiveRewardShareBasisPoints()
        << ",\"networkProofOfArchivalActive\":false"
        << ",\"selfAudit\":{\"challenges\":" << report.selfAudit.challenges
        << ",\"passed\":" << report.selfAudit.passed
        << ",\"failed\":" << report.selfAudit.failed << "}}";
    return oss.str();
  } catch (const std::exception &error) {
    return jsonError(error.what());
  }
}

std::string NodeRpcServer::handleArchiveReplication() const {
  const auto pinned = readView();
  if (m_dataDirectory == nullptr) {
    return jsonError("Data directory is not attached to this RPC server.");
  }
  if (!pinned->matchesStorage(*m_dataDirectory)) {
    return jsonError("Storage is changing. Retry the query.");
  }
  try {
    const auto &network = pinned->finalized->config().genesisConfig().networkParameters();
    const auto parameters = config::HistoryParameters::forNetwork(network.networkName());
    const HistoryStore store(*m_dataDirectory);
    const auto commitments =
        store.loadSegmentCommitments(store.contiguousSegmentCommitmentCount());
    if (!commitments || !pinned->matchesStorage(*m_dataDirectory)) {
      return jsonError("Archive segment commitments are inconsistent.");
    }
    // Replication is measured only from on-chain archival proofs, which are
    // not active yet; the report shows the byte targets and zero proven
    // replicas rather than trusting announcements.
    const archive::ArchiveReplicationReport report =
        archive::ArchiveReplicationReport::build(parameters, *commitments, {},
                                                 nullptr);
    return std::string("{\"measured\":false,\"report\":") +
           report.serializeJson() + "}";
  } catch (const std::exception &error) {
    return jsonError(error.what());
  }
}

} // namespace nodo::node
