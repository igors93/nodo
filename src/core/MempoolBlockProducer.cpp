#include "core/MempoolBlockProducer.hpp"

#include "core/BlockCapacity.hpp"
#include "core/StateTransitionEngine.hpp"
#include "core/StateTransitionPreview.hpp"
#include "core/StateTransitionPreviewContext.hpp"
#include <algorithm>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace nodo::core {

BlockProductionConfig::BlockProductionConfig()
    : m_maxTransactionsPerBlock(1000), m_minTransactionsPerBlock(1) {}

BlockProductionConfig::BlockProductionConfig(
    std::size_t maxTransactionsPerBlock, std::size_t minTransactionsPerBlock)
    : m_maxTransactionsPerBlock(maxTransactionsPerBlock),
      m_minTransactionsPerBlock(minTransactionsPerBlock) {}

std::size_t BlockProductionConfig::maxTransactionsPerBlock() const {
  return m_maxTransactionsPerBlock;
}

std::size_t BlockProductionConfig::minTransactionsPerBlock() const {
  return m_minTransactionsPerBlock;
}

bool BlockProductionConfig::isValid() const {
  return m_maxTransactionsPerBlock > 0 &&
         m_minTransactionsPerBlock <= m_maxTransactionsPerBlock;
}

BlockProductionPlan::BlockProductionPlan()
    : m_blockIndex(0), m_previousHash(), m_transactions(), m_ledgerRecords(),
      m_timestamp(0) {}

BlockProductionPlan::BlockProductionPlan(
    std::uint64_t blockIndex, crypto::Hash256 previousHash,
    std::vector<Transaction> transactions,
    std::vector<LedgerRecord> ledgerRecords, std::int64_t timestamp)
    : m_blockIndex(blockIndex), m_previousHash(previousHash),
      m_transactions(std::move(transactions)),
      m_ledgerRecords(std::move(ledgerRecords)), m_timestamp(timestamp) {}

std::uint64_t BlockProductionPlan::blockIndex() const { return m_blockIndex; }

const crypto::Hash256 &BlockProductionPlan::previousHash() const {
  return m_previousHash;
}

const std::vector<Transaction> &BlockProductionPlan::transactions() const {
  return m_transactions;
}

const std::vector<LedgerRecord> &BlockProductionPlan::ledgerRecords() const {
  return m_ledgerRecords;
}

std::int64_t BlockProductionPlan::timestamp() const { return m_timestamp; }

std::vector<crypto::Hash256> BlockProductionPlan::transactionIds() const {
  std::vector<crypto::Hash256> ids;

  for (const auto &transaction : m_transactions) {
    ids.push_back(transaction.id());
  }

  return ids;
}

bool BlockProductionPlan::isValid() const {
  if (m_blockIndex == 0 || m_previousHash.isZero() || m_timestamp <= 0) {
    return false;
  }

  if (m_ledgerRecords.empty() || m_transactions.size() > m_ledgerRecords.size()) {
    return false;
  }

  for (std::size_t index = 0; index < m_transactions.size(); ++index) {
    if (m_ledgerRecords[index].type() != LedgerRecordType::TRANSACTION) {
      return false;
    }

    if (m_ledgerRecords[index].sourceTransactionId() !=
        m_transactions[index].id()) {
      return false;
    }
  }

  for (std::size_t i = m_transactions.size(); i < m_ledgerRecords.size(); ++i) {
    if (m_ledgerRecords[i].type() == LedgerRecordType::TRANSACTION) return false;
  }
  return true;
}

std::string BlockProductionPlan::serialize() const {
  std::ostringstream oss;

  oss << "BlockProductionPlan{"
      << "blockIndex=" << m_blockIndex << ";previousHash=" << m_previousHash.toHex()
      << ";timestamp=" << m_timestamp << ";transactionIds=[";

  const std::vector<crypto::Hash256> ids = transactionIds();

  for (std::size_t index = 0; index < ids.size(); ++index) {
    if (index != 0) {
      oss << ",";
    }

    oss << ids[index].toHex();
  }

  oss << "]}";

  return oss.str();
}

std::string blockProductionStatusToString(BlockProductionStatus status) {
  switch (status) {
  case BlockProductionStatus::PRODUCED:
    return "PRODUCED";
  case BlockProductionStatus::INVALID_CONFIG:
    return "INVALID_CONFIG";
  case BlockProductionStatus::INVALID_BLOCKCHAIN:
    return "INVALID_BLOCKCHAIN";
  case BlockProductionStatus::INVALID_MEMPOOL:
    return "INVALID_MEMPOOL";
  case BlockProductionStatus::EMPTY_MEMPOOL:
    return "EMPTY_MEMPOOL";
  case BlockProductionStatus::NOT_ENOUGH_TRANSACTIONS:
    return "NOT_ENOUGH_TRANSACTIONS";
  case BlockProductionStatus::INVALID_TRANSACTION:
    return "INVALID_TRANSACTION";
  case BlockProductionStatus::BLOCK_AUDIT_FAILED:
    return "BLOCK_AUDIT_FAILED";
  default:
    return "BLOCK_AUDIT_FAILED";
  }
}

BlockProductionResult::BlockProductionResult()
    : m_status(BlockProductionStatus::BLOCK_AUDIT_FAILED),
      m_reason("Uninitialized block production result."), m_block(std::nullopt),
      m_plan() {}

BlockProductionResult
BlockProductionResult::produced(Block block, BlockProductionPlan plan) {
  BlockProductionResult result;
  result.m_status = BlockProductionStatus::PRODUCED;
  result.m_reason = "";
  result.m_block = std::move(block);
  result.m_plan = std::move(plan);
  return result;
}

BlockProductionResult
BlockProductionResult::rejected(BlockProductionStatus status,
                                std::string reason) {
  BlockProductionResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

BlockProductionStatus BlockProductionResult::status() const { return m_status; }

const std::string &BlockProductionResult::reason() const { return m_reason; }

bool BlockProductionResult::produced() const {
  return m_status == BlockProductionStatus::PRODUCED && m_block.has_value() &&
         m_plan.isValid();
}

const Block &BlockProductionResult::block() const {
  if (!m_block.has_value()) {
    throw std::logic_error("BlockProductionResult has no produced block.");
  }

  return m_block.value();
}

const BlockProductionPlan &BlockProductionResult::plan() const {
  return m_plan;
}

std::string BlockProductionResult::serialize() const {
  std::ostringstream oss;

  oss << "BlockProductionResult{"
      << "status=" << blockProductionStatusToString(m_status)
      << ";reason=" << m_reason
      << ";block=" << (m_block.has_value() ? m_block->hash().toHex() : "NONE")
      << ";plan=" << (m_plan.isValid() ? m_plan.serialize() : "NONE") << "}";

  return oss.str();
}

namespace {

BlockProductionResult produceCandidateBlockImpl(
    const Blockchain &blockchain, const mempool::Mempool &mempool,
    const AccountStateView *accountStateView,
    const StateTransitionPreviewContext *suppliedPreviewContext,
    const crypto::CryptoPolicy &policy, crypto::SecurityContext context,
    const BlockProductionConfig &config, std::int64_t timestamp,
    const std::vector<LedgerRecord> &mandatory = {}) {
  if (!config.isValid()) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::INVALID_CONFIG,
        "Block production config is invalid.");
  }

  if (blockchain.empty() || !blockchain.isTipValid() ||
      blockchain.tipHeight() == std::numeric_limits<std::uint64_t>::max()) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::INVALID_BLOCKCHAIN,
        "Blockchain is empty, invalid or has no successor height.");
  }

  if (timestamp <= 0) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::BLOCK_AUDIT_FAILED,
        "Block timestamp must be positive.");
  }

  if (!blockchain.empty() &&
      timestamp <= blockchain.tipTimestamp()) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::BLOCK_AUDIT_FAILED,
        "Block timestamp must be strictly greater than the previous block.");
  }

  if (!mempool.isValid(policy, context)) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::INVALID_MEMPOOL,
        "Mempool failed integrity audit.");
  }

  const bool protocol = suppliedPreviewContext && suppliedPreviewContext->requireDomainExecutor();
  auto limit = config.maxTransactionsPerBlock();
  if (protocol) {
    const auto executor = suppliedPreviewContext->createDomainExecutor();
    if (!executor || !suppliedPreviewContext->isAuthoritativeProtocolContext()) {
      return BlockProductionResult::rejected(BlockProductionStatus::INVALID_CONFIG,
                                             "Missing protocol execution context.");
    }
    limit = std::min(limit, BlockCapacity::transactionLimit(executor->maxTransactionsPerBlock()));
  } else if (!mandatory.empty()) {
    return BlockProductionResult::rejected(BlockProductionStatus::INVALID_CONFIG,
                                           "Mandatory work requires protocol execution.");
  }
  const bool metered = protocol && suppliedPreviewContext->baseFeePerUnit();
  auto selectable = mempool;
  if (metered) {
    selectable.reprice(static_cast<std::uint64_t>(suppliedPreviewContext->minimumFeeRawUnits()),
                       suppliedPreviewContext->baseFeePerUnit());
  }
  auto transactions = accountStateView == nullptr
      ? selectable.transactionsForBlock(limit)
      : selectable.transactionsForBlock(limit, *accountStateView);

  if (transactions.empty() && mandatory.empty()) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::EMPTY_MEMPOOL,
        "Mempool has no transactions available for block production.");
  }

  const auto minimum = metered && !mandatory.empty() ? std::size_t{0}
      : std::max(config.minTransactionsPerBlock(), std::size_t(mandatory.empty()));
  if (transactions.size() < minimum) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::NOT_ENOUGH_TRANSACTIONS,
        "Not enough transactions available for block production.");
  }

  if (!accountStateView) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::BLOCK_AUDIT_FAILED,
        "Cannot produce a non-genesis protocol block without AccountStateView: "
        "stateRoot and receiptsRoot cannot be computed from real account state.");
  }

  // Keep the full mandatory suffix. Measure each record once, using the same
  // framing as Block::encode, before spending work on signatures or execution.
  std::size_t bytes = BlockCapacity::committedFramingBytes(metered);
  if (mandatory.size() > Block::MAX_RECORDS) {
    return BlockProductionResult::rejected(BlockProductionStatus::BLOCK_AUDIT_FAILED,
                                           "Block capacity exceeded by mandatory records.");
  }
  for (const auto &record : mandatory) {
    const auto size = BlockCapacity::nestedBytes(record);
    if (size > Block::MAX_SERIALIZED_BYTES - bytes ||
        record.type() == LedgerRecordType::TRANSACTION) {
      return BlockProductionResult::rejected(BlockProductionStatus::BLOCK_AUDIT_FAILED,
                                             "Block capacity exceeded by mandatory records.");
    }
    bytes += size;
  }

  std::vector<LedgerRecord> users;
  const auto collectUsers = [&] {
    auto used = bytes;
    users.clear();
    for (const auto &transaction : transactions) {
      // The whole pool has already passed structural validation above.
      auto record = LedgerRecord::fromTransaction(transaction, policy, context, timestamp);
      const auto size = BlockCapacity::nestedBytes(record);
      if (size > Block::MAX_SERIALIZED_BYTES - used ||
          users.size() + mandatory.size() == Block::MAX_RECORDS) break;
      used += size;
      users.push_back(std::move(record));
    }
  };
  collectUsers();

  const auto candidateHeight = blockchain.nextHeight();
  const auto previewContext = suppliedPreviewContext ? *suppliedPreviewContext
      : StateTransitionPreviewContext(0, *accountStateView, true, true);
  // If resource or receipt limits bind before bytes, retry shorter nonce-safe
  // prefixes. Never drop a protocol record or reuse a partial execution.
  unsigned staleRetries = 4;
  auto low = minimum;
  auto high = users.size();
  auto count = high;
  std::optional<Block> best;
  while (low <= high) {
    std::vector<LedgerRecord> records(users.begin(), users.begin() + count);
    records.insert(records.end(), mandatory.begin(), mandatory.end());
    const Block draft(candidateHeight, blockchain.tipHash(), records, timestamp);
    const auto preview = protocol
        ? StateTransitionEngine::executeBlock(draft, previewContext)
        : StateTransitionPreview::previewBlock(draft, previewContext);
    if (preview.accepted()) {
      best.emplace(candidateHeight, blockchain.tipHash(), std::move(records),
                   timestamp, preview.stateRoot(), preview.receiptsRoot(), preview.resources());
      if (count == high) break;
      low = count + 1;
    } else if (preview.status() == StateTransitionPreviewStatus::CAPACITY_EXCEEDED &&
               count > minimum) {
      high = count - 1;
    } else if (metered && !best && staleRetries && preview.processedTransactionCount() < count &&
               (preview.status() == StateTransitionPreviewStatus::INVALID_TRANSACTION ||
                preview.status() == StateTransitionPreviewStatus::INVALID_NONCE ||
                preview.status() == StateTransitionPreviewStatus::INSUFFICIENT_BALANCE)) {
      // Parent changes can invalidate a previously admitted head. Hide it
      // only for this proposal. Its successors cannot fill the nonce gap.
      --staleRetries;
      selectable.removeTransaction(transactions[preview.processedTransactionCount()].id());
      transactions = selectable.transactionsForBlock(limit, *accountStateView);
      collectUsers();
      low = minimum;
      count = high = users.size();
      continue;
    } else if (!mandatory.empty() && count > minimum &&
               preview.processedTransactionCount() < count) {
      // A user made stale by an earlier commit cannot strand an epoch.
      // Retry the complete mandatory suffix with the valid nonce prefix.
      if (preview.processedTransactionCount() < low) break;
      high = preview.processedTransactionCount();
    } else {
      return BlockProductionResult::rejected(BlockProductionStatus::BLOCK_AUDIT_FAILED,
                                             "Candidate state transition failed: " + preview.reason());
    }
    if (low <= high) count = low + (high - low) / 2;
  }

  if (!best) {
    return BlockProductionResult::rejected(
        BlockProductionStatus::NOT_ENOUGH_TRANSACTIONS,
        "Transactions selected from the mempool do not fit in one canonical block.");
  }
  transactions.erase(transactions.begin() + (best->records().size() - mandatory.size()),
                     transactions.end());
  BlockProductionPlan plan(candidateHeight, blockchain.tipHash(),
                           std::move(transactions), best->records(), timestamp);
  if (!plan.isValid() || !best->isValid(false) || !blockchain.canAppendBlock(*best)) {
    return BlockProductionResult::rejected(BlockProductionStatus::BLOCK_AUDIT_FAILED,
                                           "Produced block failed append audit.");
  }
  return BlockProductionResult::produced(std::move(*best), std::move(plan));
}

} // namespace

BlockProductionResult MempoolBlockProducer::produceCandidateBlock(
    const Blockchain &blockchain, const mempool::Mempool &mempool,
    const crypto::CryptoPolicy &policy, crypto::SecurityContext context,
    const BlockProductionConfig &config, std::int64_t timestamp) {
  return produceCandidateBlockImpl(blockchain, mempool, nullptr, nullptr,
                                   policy, context, config, timestamp);
}

BlockProductionResult MempoolBlockProducer::produceCandidateBlock(
    const Blockchain &blockchain, const mempool::Mempool &mempool,
    const AccountStateView &accountStateView,
    const crypto::CryptoPolicy &policy, crypto::SecurityContext context,
    const BlockProductionConfig &config, std::int64_t timestamp) {
  return produceCandidateBlockImpl(blockchain, mempool, &accountStateView,
                                   nullptr, policy, context, config, timestamp);
}

BlockProductionResult MempoolBlockProducer::produceCandidateBlock(
    const Blockchain &blockchain, const mempool::Mempool &mempool,
    const StateTransitionPreviewContext &previewContext,
    const crypto::CryptoPolicy &policy, crypto::SecurityContext context,
    const BlockProductionConfig &config, std::int64_t timestamp,
    const std::vector<LedgerRecord> &mandatory) {
  return produceCandidateBlockImpl(
      blockchain, mempool, &previewContext.accountStateView(), &previewContext,
      policy, context, config, timestamp, mandatory);
}

} // namespace nodo::core
