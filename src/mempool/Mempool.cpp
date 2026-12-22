#include "core/BlockCapacity.hpp"
#include "mempool/DisplacedNonces.hpp"
#include "mempool/Mempool.hpp"
#include "core/TransactionTypePolicy.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <queue>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nodo::mempool {

namespace {

using Wide = unsigned __int128;

// No division or floating point. Each validated denominator is positive
// and at most maxTxUnits, so even the replacement bump fits in 128 bits.
bool betterRate(std::uint64_t leftFee, std::uint64_t leftUnits,
                std::uint64_t rightFee, std::uint64_t rightUnits) {
  return static_cast<Wide>(leftFee) * rightUnits >
         static_cast<Wide>(rightFee) * leftUnits;
}

bool covers(const MempoolEntry &entry, std::uint64_t feeBase,
            std::uint64_t price) {
  if (!entry.units()) return false;
  if (!price) return entry.priorityFeeRaw() >= feeBase;
  return core::BlockCapacity::feeCovered(entry.transaction(), entry.units(), price, feeBase);
}

} // namespace

bool Mempool::Priority::operator<(const Priority &other) const {
  if (betterRate(fee, units, other.fee, other.units)) return true;
  if (betterRate(other.fee, other.units, fee, units)) return false;
  if (arrival != other.arrival) return arrival < other.arrival;
  return id < other.id;
}

Mempool::Priority Mempool::priority(const MempoolEntry &entry) {
  return {entry.priorityFeeRaw(), entry.units(), entry.acceptedAt(), entry.transaction().id()};
}

MempoolConfig::MempoolConfig() : MempoolConfig(5000, 0, true, 3600) {}

MempoolConfig::MempoolConfig(std::size_t maxTransactions,
                             std::int64_t minimumFeeRaw,
                             bool replaceByHigherFee,
                             std::int64_t maxTransactionAgeSeconds,
                             std::size_t maxMempoolSizeBytes,
                             std::size_t maxTransactionSizeBytes,
                             std::size_t maxPendingPerSender,
                             std::uint64_t maxUnitsPerSender)
    : m_maxTransactions(maxTransactions), m_minimumFeeRaw(minimumFeeRaw),
      m_replaceByHigherFee(replaceByHigherFee),
      m_maxTransactionAgeSeconds(maxTransactionAgeSeconds),
      m_maxMempoolSizeBytes(maxMempoolSizeBytes),
      m_maxTransactionSizeBytes(maxTransactionSizeBytes),
      m_maxPendingPerSender(maxPendingPerSender), m_maxUnitsPerSender(maxUnitsPerSender) {}

std::size_t MempoolConfig::maxTransactions() const { return m_maxTransactions; }

std::int64_t MempoolConfig::minimumFeeRaw() const { return m_minimumFeeRaw; }

bool MempoolConfig::replaceByHigherFee() const { return m_replaceByHigherFee; }

std::int64_t MempoolConfig::maxTransactionAgeSeconds() const {
  return m_maxTransactionAgeSeconds;
}

std::size_t MempoolConfig::maxMempoolSizeBytes() const {
  return m_maxMempoolSizeBytes;
}

std::size_t MempoolConfig::maxTransactionSizeBytes() const {
  return m_maxTransactionSizeBytes;
}

bool MempoolConfig::isValid() const {
  return m_maxTransactions > 0 && m_minimumFeeRaw >= 0 &&
         m_maxTransactionAgeSeconds > 0 && m_maxMempoolSizeBytes > 0 &&
         m_maxTransactionSizeBytes > 0 && m_maxPendingPerSender > 0 && m_maxUnitsPerSender > 0;
}

MempoolEntry::MempoolEntry(core::Transaction transaction,
                           std::int64_t acceptedAt)
    : m_transaction(std::move(transaction)), m_acceptedAt(acceptedAt),
      m_units(core::BlockCapacity::estimate(m_transaction).value_or(0)),
      m_size(m_transaction.encode().size()) {}

const core::Transaction &MempoolEntry::transaction() const {
  return m_transaction;
}

std::int64_t MempoolEntry::acceptedAt() const { return m_acceptedAt; }

std::uint64_t MempoolEntry::priorityFeeRaw() const {
  return m_transaction.fee().rawUnits();
}

std::string MempoolEntry::senderNonceKey() const {
  return m_transaction.fromAddress() + "#" +
         std::to_string(m_transaction.nonce());
}

bool MempoolEntry::isValid(const crypto::CryptoPolicy &policy,
                           crypto::SecurityContext context) const {
  if (m_acceptedAt <= 0 || m_units == 0 ||
      core::BlockCapacity::estimate(m_transaction) != m_units ||
      m_size != m_transaction.encode().size()) {
    return false;
  }

  return m_transaction.isStructurallyValid(policy, context);
}

std::string MempoolEntry::serialize() const {
  std::ostringstream oss;

  oss << "MempoolEntry{"
      << "acceptedAt=" << m_acceptedAt << ";priorityFeeRaw=" << priorityFeeRaw()
      << ";units=" << m_units << ";transactionId=" << m_transaction.id().toHex() << "}";

  return oss.str();
}

std::string mempoolAdmissionStatusToString(MempoolAdmissionStatus status) {
  switch (status) {
  case MempoolAdmissionStatus::ACCEPTED:
    return "ACCEPTED";
  case MempoolAdmissionStatus::DUPLICATE:
    return "DUPLICATE";
  case MempoolAdmissionStatus::REPLACED:
    return "REPLACED";
  case MempoolAdmissionStatus::INVALID_CONFIG:
    return "INVALID_CONFIG";
  case MempoolAdmissionStatus::INVALID_TRANSACTION:
    return "INVALID_TRANSACTION";
  case MempoolAdmissionStatus::FEE_TOO_LOW:
    return "FEE_TOO_LOW";
  case MempoolAdmissionStatus::CAPACITY_REACHED:
    return "CAPACITY_REACHED";
  case MempoolAdmissionStatus::CONFLICTING_NONCE:
    return "CONFLICTING_NONCE";
  case MempoolAdmissionStatus::TRANSACTION_TOO_LARGE:
    return "TRANSACTION_TOO_LARGE";
  default:
    return "INVALID_TRANSACTION";
  }
}

MempoolAdmissionResult::MempoolAdmissionResult()
    : m_status(MempoolAdmissionStatus::INVALID_TRANSACTION),
      m_reason("Uninitialized mempool admission result."), m_transactionId(),
      m_replacedTransactionId() {}

MempoolAdmissionResult
MempoolAdmissionResult::accepted(const crypto::Hash256 &transactionId) {
  MempoolAdmissionResult result;
  result.m_status = MempoolAdmissionStatus::ACCEPTED;
  result.m_transactionId = transactionId;
  return result;
}

MempoolAdmissionResult
MempoolAdmissionResult::duplicate(const crypto::Hash256 &transactionId) {
  MempoolAdmissionResult result;
  result.m_status = MempoolAdmissionStatus::DUPLICATE;
  result.m_reason = "Transaction already exists in mempool.";
  result.m_transactionId = transactionId;
  return result;
}

MempoolAdmissionResult
MempoolAdmissionResult::replaced(const crypto::Hash256 &transactionId,
                                 const crypto::Hash256 &replacedTransactionId) {
  MempoolAdmissionResult result;
  result.m_status = MempoolAdmissionStatus::REPLACED;
  result.m_transactionId = transactionId;
  result.m_replacedTransactionId = replacedTransactionId;
  return result;
}

MempoolAdmissionResult
MempoolAdmissionResult::rejected(MempoolAdmissionStatus status,
                                 std::string reason) {
  MempoolAdmissionResult result;
  result.m_status = status;
  result.m_reason = std::move(reason);
  return result;
}

MempoolAdmissionStatus MempoolAdmissionResult::status() const {
  return m_status;
}

const std::string &MempoolAdmissionResult::reason() const { return m_reason; }

const std::optional<crypto::Hash256> &
MempoolAdmissionResult::transactionId() const {
  return m_transactionId;
}

const std::optional<crypto::Hash256> &
MempoolAdmissionResult::replacedTransactionId() const {
  return m_replacedTransactionId;
}

bool MempoolAdmissionResult::accepted() const {
  return m_status == MempoolAdmissionStatus::ACCEPTED;
}

bool MempoolAdmissionResult::duplicate() const {
  return m_status == MempoolAdmissionStatus::DUPLICATE;
}

bool MempoolAdmissionResult::replaced() const {
  return m_status == MempoolAdmissionStatus::REPLACED;
}

bool MempoolAdmissionResult::success() const {
  return accepted() || duplicate() || replaced();
}

std::string MempoolAdmissionResult::serialize() const {
  std::ostringstream oss;

  oss << "MempoolAdmissionResult{"
      << "status=" << mempoolAdmissionStatusToString(m_status)
      << ";reason=" << m_reason << ";transactionId="
      << (m_transactionId.has_value() ? m_transactionId->toHex() : "")
      << ";replacedTransactionId="
      << (m_replacedTransactionId.has_value() ? m_replacedTransactionId->toHex()
                                              : "")
      << "}";

  return oss.str();
}

// MempoolStats

std::size_t MempoolStats::countBySender(const std::string &address) const {
  const auto it = countPerSender.find(address);
  if (it == countPerSender.end()) {
    return 0;
  }
  return it->second;
}

std::string MempoolStats::serialize() const {
  std::ostringstream oss;
  oss << "MempoolStats{"
      << "totalCount=" << totalCount
      << ";highestFeeRaw=" << highestFee.rawUnits()
      << ";lowestFeeRaw=" << lowestFee.rawUnits()
      << ";averageFeeRaw=" << averageFee.rawUnits() << "}";
  return oss.str();
}

// Mempool

Mempool::Mempool(MempoolConfig config) : m_config(config) {}

bool Mempool::coversPrice(const core::Transaction &transaction,
                          std::uint64_t feeBase, std::uint64_t baseFeePerUnit) {
  const auto units = core::BlockCapacity::estimate(transaction);
  return units && (baseFeePerUnit
                       ? core::BlockCapacity::feeCovered(transaction, *units, baseFeePerUnit, feeBase)
                       : transaction.fee().rawUnits() >= feeBase);
}

std::size_t Mempool::reprice(std::uint64_t feeBase, std::uint64_t baseFeePerUnit) {
  if (m_feeBase == feeBase && m_baseFeePerUnit == baseFeePerUnit) return 0;
  Mempool updated = *this;
  updated.m_feeBase = feeBase;
  updated.m_baseFeePerUnit = baseFeePerUnit;
  // A missing predecessor makes its whole suffix ineligible until resubmission.
  for (const auto &[sender, usage] : m_usage) {
    bool stale = false;
    for (const auto *entry : pendingForSender(sender)) {
      stale = stale || !covers(*entry, feeBase, baseFeePerUnit);
      if (stale) updated.removeTransaction(entry->transaction().id());
    }
  }
  const auto removed = size() - updated.size();
  *this = std::move(updated);
  return removed;
}

const MempoolEntry *Mempool::tail(const std::string &sender) const {
  auto it = m_bySenderNonce.upper_bound({sender, UINT64_MAX});
  if (it == m_bySenderNonce.begin()) return nullptr;
  --it;
  return it->first.first == sender ? entry(it->second) : nullptr;
}

std::vector<const MempoolEntry *>
Mempool::pendingForSender(const std::string &sender) const {
  std::vector<const MempoolEntry *> result;
  for (auto it = m_bySenderNonce.lower_bound({sender, 0});
       it != m_bySenderNonce.end() && it->first.first == sender; ++it) {
    result.push_back(&m_entriesById.at(it->second));
  }
  return result;
}

std::vector<const MempoolEntry *>
Mempool::pendingForType(core::TransactionType type) const {
  std::vector<const MempoolEntry *> result;
  for (auto it = m_byType.lower_bound({type, {}});
       it != m_byType.end() && it->first.first == type; ++it) {
    result.push_back(&m_entriesById.at(it->first.second));
  }
  return result;
}

std::uint64_t Mempool::minimumReplacementFee(std::uint64_t existingFeeRaw) {
  const auto fee = utils::Amount::fromRawUnits(existingFeeRaw);
  if (fee.isZero()) return 1;
  // Round the 10% bump upward. A threshold above the historical ceiling
  // cannot be paid and must never be rounded down to that ceiling.
  const auto numerator =
      static_cast<unsigned __int128>(fee.rawUnits()) * REPLACEMENT_NUMERATOR;
  const auto required =
      (numerator + REPLACEMENT_DENOMINATOR - 1) / REPLACEMENT_DENOMINATOR;
  return utils::Amount::fromRawUnits(required).rawUnits();
}

bool Mempool::meetsReplacementFee(utils::Amount current, utils::Amount incoming) {
  try {
    return incoming.rawUnits() >= minimumReplacementFee(current.rawUnits());
  } catch (const std::overflow_error &) {
    // No representable fee can replace this entry. Keep the original.
    return false;
  }
}

std::size_t Mempool::currentMempoolSizeBytes() const {
  return m_currentMempoolSizeBytes;
}

MempoolAdmissionResult Mempool::admitTransaction(
    const core::Transaction &transaction, const crypto::CryptoPolicy &policy,
    crypto::SecurityContext context, std::int64_t acceptedAt) {
  if (!m_config.isValid()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_CONFIG,
        "Mempool configuration is invalid.");
  }

  if (acceptedAt <= 0) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Mempool acceptedAt timestamp must be positive.");
  }

  if (!transaction.isStructurallyValid(policy, context)) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Transaction failed structural or policy validation.");
  }

  if (!core::TransactionTypePolicyRegistry::isMempoolType(transaction.type())) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Transaction type is not user-submittable.");
  }

  if (transaction.fee().signedRawUnits() < m_config.minimumFeeRaw()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::FEE_TOO_LOW,
        "Transaction fee is below mempool minimum.");
  }

  // A congested metered chain can legitimately require more than the
  // original flat-fee guard. Never truncate a valid congestion price.
  if (!m_baseFeePerUnit && transaction.fee().rawUnits() > 1'000'000'000'000ULL) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Transaction fee is absurdly high (Fat-Finger protection limit).");
  }

  if (transaction.fromAddress() == transaction.toAddress()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Self-transfers are not allowed.");
  }

  if (contains(transaction.id())) {
    return MempoolAdmissionResult::duplicate(transaction.id());
  }

  MempoolEntry incoming(transaction, acceptedAt);
  const auto incomingSize = incoming.encodedSize();
  if (incomingSize > m_config.maxTransactionSizeBytes()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::TRANSACTION_TOO_LARGE,
        "Transaction size exceeds maximum transaction size limit.");
  }

  if (incomingSize > m_config.maxMempoolSizeBytes()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::CAPACITY_REACHED,
        "Transaction size exceeds maximum mempool capacity.");
  }

  if (!incoming.units()) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::INVALID_TRANSACTION,
        "Transaction exceeds resource limits.");
  }
  if (!covers(incoming, m_feeBase, m_baseFeePerUnit)) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::FEE_TOO_LOW,
        "Transaction fee is below the next block resource price.");
  }

  // All indices are persistent trees. Mutate a private version so a failed
  // replacement, quota check or multi-entry eviction cannot leak a write.
  Mempool staged = *this;
  const auto &sender = transaction.fromAddress();
  const auto *replaced = m_bySenderNonce.get({sender, transaction.nonce()});
  if (replaced) {
    const auto &old = m_entriesById.at(*replaced);
    if (!m_config.replaceByHigherFee() ||
        !meetsReplacementFee(old.transaction().fee(), transaction.fee()) ||
        static_cast<Wide>(incoming.priorityFeeRaw()) * old.units() * REPLACEMENT_DENOMINATOR <
            static_cast<Wide>(old.priorityFeeRaw()) * incoming.units() * REPLACEMENT_NUMERATOR) {
      return MempoolAdmissionResult::rejected(
          MempoolAdmissionStatus::CONFLICTING_NONCE,
          "Replacement must be enabled and raise both fee and fee rate by at least 10%.");
    }
    staged.removeTransaction(*replaced);
  }

  const auto *used = staged.m_usage.get(sender);
  if ((used && used->count >= m_config.maxPendingPerSender()) ||
      incoming.units() > m_config.maxUnitsPerSender() - (used ? used->units : 0)) {
    return MempoolAdmissionResult::rejected(
        MempoolAdmissionStatus::CAPACITY_REACHED, "Sender pending count or resource quota exceeded.");
  }

  while (staged.size() >= m_config.maxTransactions() ||
         staged.currentMempoolSizeBytes() > m_config.maxMempoolSizeBytes() - incomingSize) {
    auto victim = staged.m_tails.rbegin();
    const auto last = staged.m_tails.rend();
    if (victim != last) {
      const auto &tx = staged.m_entriesById.at(victim->first.id).transaction();
      if (tx.fromAddress() == sender && tx.nonce() < transaction.nonce()) ++victim;
    }
    if (victim == last ||
        !betterRate(incoming.priorityFeeRaw(), incoming.units(), victim->first.fee,
                    victim->first.units)) {
      return MempoolAdmissionResult::rejected(
          staged.size() >= m_config.maxTransactions()
              ? MempoolAdmissionStatus::CAPACITY_REACHED
              : MempoolAdmissionStatus::FEE_TOO_LOW,
          "No lower-rate transaction can be evicted without breaking a nonce chain.");
    }
    staged.removeTransaction(victim->first.id);
  }

  staged.insertEntry(std::move(incoming));
  auto result = replaced ? MempoolAdmissionResult::replaced(transaction.id(), *replaced)
                         : MempoolAdmissionResult::accepted(transaction.id());
  *this = std::move(staged);
  return result;
}

void Mempool::insertEntry(MempoolEntry incoming) {
  const auto &tx = incoming.transaction();
  const auto &sender = tx.fromAddress();
  const auto *oldTail = tail(sender);
  if (!oldTail || oldTail->transaction().nonce() < tx.nonce()) {
    if (oldTail) m_tails.erase(priority(*oldTail));
    m_tails.emplace(priority(incoming), true);
  }
  auto usage = m_usage.contains(sender) ? m_usage.at(sender) : SenderUsage{};
  ++usage.count;
  usage.units += incoming.units();
  m_usage.insert_or_assign(sender, usage);
  m_bySenderNonce.emplace({sender, tx.nonce()}, tx.id());
  m_byType.emplace({tx.type(), tx.id()}, true);
  m_currentMempoolSizeBytes += incoming.encodedSize();
  const auto id = tx.id();
  m_entriesById.emplace(id, std::move(incoming));
}

bool Mempool::contains(const crypto::Hash256 &transactionId) const {
  return m_entriesById.find(transactionId) != m_entriesById.end();
}

const MempoolEntry *Mempool::entry(const crypto::Hash256 &transactionId) const {
  const auto found = m_entriesById.find(transactionId);

  if (found == m_entriesById.end()) {
    return nullptr;
  }

  return &found->second;
}

bool Mempool::removeTransaction(const crypto::Hash256 &transactionId) {
  const auto found = m_entriesById.find(transactionId);

  if (found == m_entriesById.end()) {
    return false;
  }

  const auto &entry = found->second;
  const auto &tx = entry.transaction();
  const auto &sender = tx.fromAddress();
  m_currentMempoolSizeBytes -= entry.encodedSize();
  m_bySenderNonce.erase({sender, tx.nonce()});
  m_byType.erase({tx.type(), tx.id()});
  auto usage = m_usage.at(sender);
  --usage.count;
  usage.units -= entry.units();
  if (usage.count) m_usage.insert_or_assign(sender, usage);
  else m_usage.erase(sender);
  if (m_tails.erase(priority(entry))) {
    if (const auto *next = tail(sender)) m_tails.emplace(priority(*next), true);
  }
  m_entriesById.erase(transactionId);

  return true;
}

std::size_t Mempool::pruneExpired(std::int64_t currentTime) {
  if (currentTime <= 0) {
    return 0;
  }

  std::map<std::string, std::uint64_t> expired;
  for (const auto &[transactionId, entry] : m_entriesById) {
    if (currentTime > entry.acceptedAt() &&
        currentTime - entry.acceptedAt() >
            m_config.maxTransactionAgeSeconds()) {
      const auto &tx = entry.transaction();
      const auto [first, inserted] = expired.emplace(tx.fromAddress(), tx.nonce());
      if (!inserted) first->second = std::min(first->second, tx.nonce());
    }
  }

  // A younger successor cannot execute after its predecessor expires. Free
  // its quota as well, so a full queue can resubmit the missing nonce.
  std::size_t removed = 0;
  for (const auto &[sender, nonce] : expired) {
    for (auto it = m_bySenderNonce.lower_bound({sender, nonce});
         it != m_bySenderNonce.end() && it->first.first == sender; ++it) {
      if (removeTransaction(it->second)) ++removed;
    }
  }
  return removed;
}

std::size_t Mempool::removeConflicting(const std::string &sender,
                                       std::uint64_t upToNonce) {
  std::size_t removed = 0;
  DisplacedNonces conflicts(upToNonce);
  // The iterator pins the old version, even as the live queue advances.
  for (auto it = m_bySenderNonce.lower_bound({sender, 0});
       it != m_bySenderNonce.end() && it->first.first == sender;
       ++it) {
    if (!removed && it->first.second > upToNonce) break;
    const auto *pending = entry(it->second);
    if (pending && conflicts.drops(it->first.second, it->second,
                                   pending->transaction().inputCoinLotIds()) &&
        removeTransaction(it->second)) ++removed;
  }
  return removed;
}

std::vector<core::Transaction>
Mempool::transactionsForBlock(std::size_t maxCount) const {
  if (!maxCount) return {};
  // The immutable map owns the entries throughout this read. A small RPC
  // preview should copy only its result, even when the pool is full.
  std::vector<const MempoolEntry *> selected;
  selected.reserve(std::min(maxCount, size()));
  const auto before = [](const auto *left, const auto *right) {
    return priority(*left) < priority(*right);
  };
  for (const auto &[id, entry] : m_entriesById) {
    if (selected.size() == maxCount) {
      if (!(priority(entry) < priority(*selected.front()))) continue;
      std::pop_heap(selected.begin(), selected.end(), before);
      selected.pop_back();
    }
    selected.push_back(&entry);
    std::push_heap(selected.begin(), selected.end(), before);
  }
  std::sort_heap(selected.begin(), selected.end(), before);
  std::vector<core::Transaction> transactions;
  transactions.reserve(selected.size());
  for (const auto *entry : selected) transactions.push_back(entry->transaction());
  return transactions;
}

std::vector<core::Transaction> Mempool::transactionsForBlock(
    std::size_t maxCount,
    const core::AccountStateView &accountStateView) const {
  return transactionsForBlockByFee(maxCount, accountStateView);
}

std::vector<core::Transaction> Mempool::transactionsForBlockByFee(
    std::size_t maxCount,
    const core::AccountStateView &accountStateView) const {
  if (!maxCount || !accountStateView.isConsistent()) return {};

  // Only the sender's next nonce competes. Pop one head and expose at most
  // one successor. No repeated scan of the entire pool per selected user.
  auto lower = [](const auto *a, const auto *b) { return priority(*b) < priority(*a); };
  std::priority_queue<const MempoolEntry *, std::vector<const MempoolEntry *>,
                      decltype(lower)> ready(lower);
  const auto enqueue = [&](const std::string &sender, std::uint64_t previous) {
    if (previous == UINT64_MAX) return;
    const auto *id = m_bySenderNonce.get({sender, previous + 1});
    if (id) ready.push(&m_entriesById.at(*id));
  };
  for (const auto &[sender, usage] : m_usage) {
    enqueue(sender, accountStateView.accountOrDefault(sender).nonce());
  }
  std::vector<core::Transaction> transactions;
  transactions.reserve(std::min(size(), maxCount));
  while (!ready.empty() && transactions.size() < maxCount) {
    const auto &tx = ready.top()->transaction();
    ready.pop();
    transactions.push_back(tx);
    enqueue(tx.fromAddress(), tx.nonce());
  }
  return transactions;
}

MempoolStats Mempool::stats() const {
  MempoolStats result;
  result.totalCount = m_entriesById.size();

  if (m_entriesById.empty()) {
    return result;
  }

  std::uint64_t highest = 0;
  std::uint64_t lowest = utils::Amount::MAX_RAW_UNITS;
  unsigned __int128 sum = 0;

  for (const auto &[_, entry] : m_entriesById) {
    const auto fee = entry.priorityFeeRaw();

    if (fee > highest) {
      highest = fee;
    }
    if (fee < lowest) {
      lowest = fee;
    }
    sum += fee;

    result.countPerSender[entry.transaction().fromAddress()]++;
    result.unitsPerSender[entry.transaction().fromAddress()] += entry.units();
  }

  result.highestFee = utils::Amount::fromRawUnits(highest);
  result.lowestFee = utils::Amount::fromRawUnits(lowest);
  result.averageFee = utils::Amount::fromRawUnits(sum / m_entriesById.size());

  return result;
}

std::size_t Mempool::size() const { return m_entriesById.size(); }

bool Mempool::empty() const { return m_entriesById.empty(); }

bool Mempool::replaceByHigherFee() const {
  return m_config.replaceByHigherFee();
}

bool Mempool::isValid(const crypto::CryptoPolicy &policy,
                      crypto::SecurityContext context) const {
  if (!m_config.isValid()) {
    return false;
  }

  if (size() != m_bySenderNonce.size() || size() != m_byType.size() ||
      m_usage.size() != m_tails.size()) {
    return false;
  }

  if (m_entriesById.size() > m_config.maxTransactions()) {
    return false;
  }

  std::size_t calculatedSize = 0;
  std::map<std::string, SenderUsage> measured;
  for (const auto &[transactionId, entry] : m_entriesById) {
    if (transactionId != entry.transaction().id()) {
      return false;
    }

    if (!entry.isValid(policy, context)) {
      return false;
    }

    const auto &tx = entry.transaction();
    const auto *indexed = m_bySenderNonce.get({tx.fromAddress(), tx.nonce()});
    if (!indexed || *indexed != transactionId || !m_byType.contains({tx.type(), transactionId}) ||
        !covers(entry, m_feeBase, m_baseFeePerUnit)) return false;
    auto &usage = measured[tx.fromAddress()];
    if (++usage.count > m_config.maxPendingPerSender() ||
        entry.units() > m_config.maxUnitsPerSender() - usage.units) return false;
    usage.units += entry.units();
    calculatedSize += entry.encodedSize();
  }
  if (m_usage.size() != measured.size()) return false;
  for (const auto &[sender, usage] : measured) {
    const auto *expected = m_usage.get(sender);
    const auto *last = tail(sender);
    if (!expected || *expected != usage || !last || !m_tails.contains(priority(*last))) return false;
  }

  if (m_currentMempoolSizeBytes != calculatedSize) {
    return false;
  }

  if (m_currentMempoolSizeBytes > m_config.maxMempoolSizeBytes()) {
    return false;
  }

  return true;
}

std::string Mempool::serialize() const {
  std::ostringstream oss;

  oss << "Mempool{"
      << "size=" << m_entriesById.size() << ";entries=[";

  bool first = true;

  for (const auto &[_, entry] : m_entriesById) {
    if (!first) {
      oss << ",";
    }

    oss << entry.serialize();
    first = false;
  }

  oss << "]}";

  return oss.str();
}

} // namespace nodo::mempool
