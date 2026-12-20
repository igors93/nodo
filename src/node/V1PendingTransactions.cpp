#include "node/V1ValidationContext.hpp"

#include "economics/V1ResourceFee.hpp"

#include <algorithm>
#include <queue>
#include <set>
#include <stdexcept>

namespace nodo::node {
namespace {
using Meter = economics::V1ResourceFee;
constexpr std::size_t senderLimit = 64;
constexpr std::size_t poolLimit = 4096;
} // namespace

bool V1ValidationContext::Pending::preferred(const Pending &other) const {
  using Wide = unsigned __int128;
  const auto lhs = Wide(tx.fee) * other.units;
  const auto rhs = Wide(other.tx.fee) * units;
  if (lhs != rhs) return lhs > rhs;
  return arrival != other.arrival ? arrival < other.arrival : id < other.id;
}

std::size_t V1ValidationContext::pendingCount() const {
  std::size_t count = 0;
  for (const auto &entry : m_pool) count += entry.second.size();
  return count;
}

void V1ValidationContext::simulate(Queue &queue) const {
  const auto h = previewHeader();
  const auto &params = m_state.parametersAt(epoch(h.height));
  std::vector<Codec::Transaction> transactions;
  for (const auto &entry : queue) transactions.push_back(entry.tx);
  const auto receipts = Execution::previewTransactions(
      m_state, validatorHistory(), m_genesis, h, transactions);
  std::uint64_t remaining = params.maxBlockUnits / 4;
  for (std::size_t i = 0; i < queue.size(); ++i) {
    const auto units = receipts.at(i).units;
    Execution::require(units && units <= remaining, "SENDER_UNITS");
    queue[i].units = units;
    remaining -= units;
  }
}

bool V1ValidationContext::admitTransactions(
    const std::vector<Codec::Transaction> &transactions, std::int64_t arrival) {
  if (arrival <= 0 || transactions.empty() || transactions.size() > 128) return false;
  try {
    // Stage the complete response. A malformed final body cannot install
    // earlier transactions or evict a pending nonce.
    auto staged = m_pool;
    std::set<Digest> changed, incoming;
    auto count = pendingCount();
    for (const auto &tx : transactions) {
      const auto id = Codec::hashTransaction(tx);
      if (!incoming.insert(id).second) return false;
      const auto owner = Codec::deriveAccountId(tx.senderKey);
      auto &queue = staged[owner];
      if (std::any_of(queue.begin(), queue.end(), [&](const auto &e) { return e.id == id; }))
        continue;
      if (queue.size() == senderLimit) return false;
      queue.push_back({tx, id, arrival, 0});
      ++count;
      changed.insert(owner);
    }
    for (const auto &owner : changed) {
      auto &queue = staged.at(owner);
      std::sort(queue.begin(), queue.end(), [](const auto &a, const auto &b) {
        return a.tx.nonce < b.tx.nonce;
      });
      simulate(queue);
    }
    // Evict tails only. Removing the head could leave an unexecutable
    // nonce suffix. Require every item in the incoming batch to survive.
    while (count > poolLimit) {
      const auto worst = std::min_element(staged.begin(), staged.end(),
          [](const auto &a, const auto &b) { return b.second.back().preferred(a.second.back()); });
      if (incoming.contains(worst->second.back().id)) return false;
      worst->second.pop_back();
      if (worst->second.empty()) staged.erase(worst);
      --count;
    }
    m_pool.swap(staged);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

void V1ValidationContext::refreshPool() noexcept {
  // Run only after the complete batch is durable. A local policy failure
  // cannot roll back an authenticated commit or retain a stale price.
  for (auto it = m_pool.begin(); it != m_pool.end();) {
    auto &queue = it->second;
    try {
      const auto account = m_state.accounts.find(it->first);
      if (account != m_state.accounts.end())
        std::erase_if(queue, [&](const auto &e) { return e.tx.nonce <= account->second.nonce; });
      if (!queue.empty()) simulate(queue);
    } catch (const std::exception &) {
      queue.clear();
    }
    if (queue.empty()) it = m_pool.erase(it);
    else ++it;
  }
}

V1ValidationContext::Codec::Proposal V1ValidationContext::buildPendingCandidate(
    std::uint64_t round, const std::optional<Codec::QuorumCertificate> &parentQc,
    const std::vector<Codec::Evidence> &evidence,
    std::vector<Codec::Receipt> *receipts) const {
  using Cursor = std::pair<const Queue *, std::size_t>;
  const auto lower = [](Cursor a, Cursor b) {
    return b.first->at(b.second).preferred(a.first->at(a.second));
  };
  std::priority_queue<Cursor, std::vector<Cursor>, decltype(lower)> heads(lower);
  for (const auto &entry : m_pool) heads.emplace(&entry.second, 0);
  const auto &params = m_state.parametersAt(epoch(nextHeight()));
  auto budget = 3 * params.maxBlockUnits / 4;
  std::vector<Codec::Transaction> users;
  while (!heads.empty() && users.size() < Meter::kMaxTransactionsPerBlock) {
    const auto [queue, index] = heads.top();
    heads.pop();
    const auto &entry = queue->at(index);
    if (entry.units > budget) continue;
    budget -= entry.units;
    users.push_back(entry.tx);
    if (index + 1 < queue->size()) heads.emplace(queue, index + 1);
  }

  // The signed-input path is strict. Only this local selector may shorten
  // a prefix. Every attempt starts at the same parent, with all evidence,
  // due actions, epoch work and both schedule updates intact.
  if (users.empty()) return buildCandidate(round, parentQc, users, evidence, receipts);
  try {
    return buildCandidate(round, parentQc, users, evidence, receipts);
  } catch (const std::invalid_argument &) {
    // Recheck the mandatory-only candidate if even the first user fails.
  }
  std::size_t low = 0, high = users.size() - 1;
  while (low < high) {
    const auto count = low + (high - low + 1) / 2;
    try {
      (void)buildCandidate(round, parentQc, {users.begin(), users.begin() + count}, evidence);
      low = count;
    } catch (const std::invalid_argument &) {
      high = count - 1;
    }
  }
  users.resize(low);
  return buildCandidate(round, parentQc, users, evidence, receipts);
}
} // namespace nodo::node
